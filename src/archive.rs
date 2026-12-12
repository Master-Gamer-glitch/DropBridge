//! Streaming decoders for AirDrop upload bodies.
//!
//! Finder uploads `application/x-dvzip`: frames of `[u32 BE header][payload]`, where the
//! header's top bit marks a stored (uncompressed) payload, otherwise zlib, and the low
//! 31 bits are the payload length. The decoded bytes are a cpio archive in odc format
//! (`070707` magic). Older senders upload that cpio directly as `application/x-cpio`,
//! OpenDrop-style ones gzipped.
//! For sending, `odc_header`/`odc_trailer` write the same format (see `airdrop_send.rs`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

/// Largest dvzip frame we accept; Finder uses 128 KiB.
const MAX_FRAME: usize = 16 << 20;

/// Decode one dvzip frame header. Returns (payload length, stored uncompressed).
pub fn dvzip_header(hdr: [u8; 4]) -> Result<(usize, bool)> {
    let v = u32::from_be_bytes(hdr);
    let len = (v & 0x7FFF_FFFF) as usize;
    if len > MAX_FRAME {
        bail!("dvzip frame too large: {len}");
    }
    Ok((len, v & 0x8000_0000 != 0))
}

pub fn dvzip_payload(payload: &[u8], stored: bool) -> Result<Vec<u8>> {
    if stored {
        return Ok(payload.to_vec());
    }
    let mut out = Vec::with_capacity(payload.len() * 2);
    flate2::read::ZlibDecoder::new(payload)
        .read_to_end(&mut out)
        .context("bad zlib frame")?;
    Ok(out)
}

const HEADER_LEN: usize = 76;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;

enum State {
    Header(Vec<u8>),
    Name { buf: Vec<u8>, size: usize, mode: u32, data: u64 },
    Data { left: u64, file: Option<File> },
    Done,
}

/// Push-based cpio (odc) extractor that writes regular files under `root`.
pub struct CpioExtractor {
    root: PathBuf,
    state: State,
    files: Vec<PathBuf>,
}

impl CpioExtractor {
    pub fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf(), state: State::Header(Vec::new()), files: Vec::new() }
    }

    pub fn feed(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            match &mut self.state {
                State::Done => return Ok(()), // ignore padding after the trailer
                State::Header(buf) => {
                    let take = (HEADER_LEN - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if buf.len() == HEADER_LEN {
                        let h = std::mem::take(buf);
                        if &h[..6] != b"070707" {
                            bail!("not a cpio odc header");
                        }
                        self.state = State::Name {
                            buf: Vec::new(),
                            mode: octal(&h[18..24])? as u32,
                            size: octal(&h[59..65])? as usize,
                            data: octal(&h[65..76])?,
                        };
                    }
                }
                State::Name { buf, size, mode, data: len } => {
                    let take = (*size - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if buf.len() == *size {
                        let (name, mode, len) = (std::mem::take(buf), *mode, *len);
                        self.start_entry(&name, mode, len)?;
                    }
                }
                State::Data { left, file } => {
                    let take = (*left).min(data.len() as u64) as usize;
                    if let Some(f) = file {
                        f.write_all(&data[..take])?;
                    }
                    *left -= take as u64;
                    data = &data[take..];
                    if *left == 0 {
                        self.state = State::Header(Vec::new());
                    }
                }
            }
        }
        Ok(())
    }

    fn start_entry(&mut self, raw_name: &[u8], mode: u32, len: u64) -> Result<()> {
        let name = std::str::from_utf8(raw_name.strip_suffix(&[0]).unwrap_or(raw_name))
            .context("non-UTF-8 file name")?;
        if name == "TRAILER!!!" {
            self.state = State::Done;
            return Ok(());
        }
        let rel = safe_relative(name)?;
        let path = self.root.join(&rel);
        let mut file = None;
        match mode & S_IFMT {
            S_IFDIR => fs::create_dir_all(&path)?,
            S_IFREG if rel.as_os_str().is_empty() => bail!("file entry without a name"),
            // AppleDouble metadata (`._name`) that Finder packs next to each file.
            S_IFREG if rel.file_name().is_some_and(|n| n.as_encoded_bytes().starts_with(b"._")) => {}
            S_IFREG => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                file = Some(File::create(&path)?);
                self.files.push(path);
            }
            _ => {} // symlinks and specials are skipped
        }
        self.state = if len == 0 { State::Header(Vec::new()) } else { State::Data { left: len, file } };
        Ok(())
    }

    /// Regular files written, in archive order. Errors if the archive was cut short.
    pub fn finish(self) -> Result<Vec<PathBuf>> {
        match self.state {
            State::Done if !self.files.is_empty() => Ok(self.files),
            State::Done => bail!("archive contains no files"),
            _ => bail!("truncated cpio archive"),
        }
    }
}

/// odc header for one entry; the entry's `size` bytes of data follow it, unpadded.
pub fn odc_header(name: &str, mode: u32, ino: u32, mtime: u64, size: u64) -> Result<Vec<u8>> {
    let namesize = name.len() + 1; // NUL included
    // Fixed-width octal fields: 6 digits, 11 for mtime and size.
    if namesize > 0o777777 || ino > 0o777777 || mode > 0o777777 || size > 0o77777777777 {
        bail!("{name:?} does not fit in a cpio header");
    }
    let mut v = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0, ino, mode, 0, 0, 1, 0, mtime.min(0o77777777777), namesize, size
    )
    .into_bytes();
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    Ok(v)
}

pub fn odc_trailer() -> Vec<u8> {
    odc_header("TRAILER!!!", 0, 0, 0, 0).expect("trailer fits")
}

/// Lets a decoder (e.g. gzip) write straight into the extractor.
pub struct Feed(pub CpioExtractor);

impl Write for Feed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.feed(buf).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn octal(field: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(field)?;
    u64::from_str_radix(s, 8).with_context(|| format!("bad octal field {s:?}"))
}

/// Reject absolute paths and `..` so a sender can't write outside the transfer folder.
fn safe_relative(name: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in Path::new(name).components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => bail!("unsafe path in archive: {name:?}"),
        }
    }
    Ok(out)
}

/// Phones have no folders, so each top-level folder in `files` (paths under `root`) becomes one
/// `<folder>.zip` in `out`, keeping its structure; loose files stay as they are. Order follows
/// `files`. Falls back to `files` unchanged if a zip would need Zip64 (4 GiB, 65535 entries).
pub fn zip_folders(root: &Path, files: Vec<PathBuf>, out: &Path) -> Result<Vec<PathBuf>> {
    let mut result: Vec<PathBuf> = Vec::new();
    let mut folders: Vec<(String, Vec<PathBuf>)> = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(root).context("file outside the upload")?;
        let mut parts = rel.components();
        let top = parts.next().context("empty path")?.as_os_str().to_string_lossy().into_owned();
        if parts.next().is_none() {
            result.push(f.clone());
            continue;
        }
        match folders.iter_mut().find(|(name, _)| *name == top) {
            Some((_, members)) => members.push(f.clone()),
            None => {
                result.push(out.join(format!("{top}.zip")));
                folders.push((top, vec![f.clone()]));
            }
        }
    }
    if folders.is_empty() {
        return Ok(files);
    }
    fs::create_dir_all(out)?;
    for (top, members) in &folders {
        if !write_zip(&out.join(format!("{top}.zip")), root, members)? {
            log::info!("folder {top} is too big to zip; sending its files one by one");
            return Ok(files);
        }
    }
    Ok(result)
}

/// A stored (uncompressed) zip of `files`, named by their path under `root`. False if it would
/// need Zip64. Two passes per file: CRC first, so the header can precede the data.
fn write_zip(path: &Path, root: &Path, files: &[PathBuf]) -> Result<bool> {
    const LIMIT: u64 = u32::MAX as u64;
    if files.len() >= 0xffff {
        return Ok(false);
    }
    let mut out = std::io::BufWriter::new(File::create(path)?);
    let mut central = Vec::new();
    let mut offset = 0u64;
    let mut buf = vec![0u8; 128 * 1024];
    for f in files {
        let name = f.strip_prefix(root)?.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
        let (mut crc, mut size) = (flate2::Crc::new(), 0u64);
        let mut file = File::open(f)?;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            crc.update(&buf[..n]);
            size += n as u64;
        }
        if size >= LIMIT || offset >= LIMIT {
            return Ok(false);
        }
        // version 20, UTF-8 names (bit 11), stored, 1980-01-01 00:00 (DOS time/date).
        let common = |sig: u32| {
            let mut h = sig.to_le_bytes().to_vec();
            if sig == 0x0201_4b50 {
                h.extend(20u16.to_le_bytes()); // made by
            }
            for v in [20u16, 0x0800, 0, 0, 0x0021] {
                h.extend(v.to_le_bytes());
            }
            for v in [crc.sum(), size as u32, size as u32] {
                h.extend(v.to_le_bytes());
            }
            h.extend((name.len() as u16).to_le_bytes());
            h.extend(0u16.to_le_bytes()); // extra
            h
        };
        let mut c = common(0x0201_4b50);
        c.extend([0u8; 10]); // comment length, disk, internal and external attributes
        c.extend((offset as u32).to_le_bytes());
        c.extend(name.as_bytes());
        central.extend(c);
        let mut local = common(0x0403_4b50);
        local.extend(name.as_bytes());
        out.write_all(&local)?;
        let copied = std::io::copy(&mut File::open(f)?.take(size), &mut out)?;
        if copied != size {
            bail!("{} changed while zipping", f.display());
        }
        offset += local.len() as u64 + size;
    }
    if offset >= LIMIT {
        return Ok(false);
    }
    out.write_all(&central)?;
    let mut end = 0x0605_4b50u32.to_le_bytes().to_vec();
    for v in [0u16, 0, files.len() as u16, files.len() as u16] {
        end.extend(v.to_le_bytes());
    }
    end.extend((central.len() as u32).to_le_bytes());
    end.extend((offset as u32).to_le_bytes());
    end.extend(0u16.to_le_bytes());
    out.write_all(&end)?;
    out.flush()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_become_zips() {
        let root = std::env::temp_dir().join(format!("dropbridge-zip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (up, out) = (root.join("up"), root.join("zips"));
        let write = |rel: &str, data: &[u8]| {
            let p = up.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, data).unwrap();
            p
        };
        let files = vec![
            write("Trip/day 1/a.jpg", b"aaa"),
            write("loose.txt", b"hello"),
            write("Trip/b.txt", b"bb"),
            write("Notes/ñ.md", b""),
        ];
        let sent = zip_folders(&up, files, &out).unwrap();
        assert_eq!(sent, vec![out.join("Trip.zip"), up.join("loose.txt"), out.join("Notes.zip")]);
        let list = std::process::Command::new("/usr/bin/unzip").arg("-Z1").arg(out.join("Trip.zip")).output().unwrap();
        assert_eq!(String::from_utf8(list.stdout).unwrap(), "Trip/day 1/a.jpg\nTrip/b.txt\n");
        for zip in ["Trip.zip", "Notes.zip"] {
            let test = std::process::Command::new("/usr/bin/unzip").arg("-tq").arg(out.join(zip)).output().unwrap();
            assert!(test.status.success(), "{zip}: {}", String::from_utf8_lossy(&test.stdout));
        }
        let a = std::process::Command::new("/usr/bin/unzip").arg("-p").arg(out.join("Trip.zip")).arg("Trip/day 1/a.jpg").output().unwrap();
        assert_eq!(a.stdout, b"aaa");

        let loose = vec![write("x.txt", b"x")];
        assert_eq!(zip_folders(&up, loose.clone(), &root.join("none")).unwrap(), loose, "nothing to zip");
        let _ = fs::remove_dir_all(&root);
    }

    fn entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
        let name = format!("{name}\0");
        let mut v = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0, 0, mode, 501, 20, 1, 0, 0, name.len(), data.len()
        )
        .into_bytes();
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
        v
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dropbridge-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn extracts_files_fed_in_tiny_pieces() {
        let mut ar = entry(".", 0o040755, b"");
        ar.extend(entry("./dir/a.txt", 0o100644, b"hello"));
        ar.extend(entry("./empty", 0o100644, b""));
        ar.extend(entry("./._empty", 0o100644, b"\0\x05\x16\x07appledouble"));
        ar.extend(entry("TRAILER!!!", 0, b""));
        let root = tmp("ok");
        let mut x = CpioExtractor::new(&root);
        for b in ar.chunks(7) {
            x.feed(b).unwrap();
        }
        let files = x.finish().unwrap();
        assert_eq!(files, vec![root.join("dir/a.txt"), root.join("empty")]);
        assert_eq!(fs::read(root.join("dir/a.txt")).unwrap(), b"hello");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_path_traversal() {
        let root = tmp("evil");
        let mut x = CpioExtractor::new(&root);
        assert!(x.feed(&entry("../evil", 0o100644, b"x")).is_err());
        let mut x = CpioExtractor::new(&root);
        assert!(x.feed(&entry("/etc/evil", 0o100644, b"x")).is_err());
    }

    #[test]
    fn truncated_archive_is_an_error() {
        let root = tmp("trunc");
        let mut x = CpioExtractor::new(&root);
        let ar = entry("./a", 0o100644, b"hello");
        x.feed(&ar[..ar.len() - 2]).unwrap();
        assert!(x.finish().is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn writer_round_trips_through_extractor() {
        let mut ar = odc_header("./a.txt", S_IFREG | 0o644, 1, 1_700_000_000, 5).unwrap();
        ar.extend(b"hello");
        ar.extend(odc_header("./é b.bin", S_IFREG | 0o644, 2, 0, 0).unwrap());
        ar.extend(odc_trailer());
        let root = tmp("writer");
        let mut x = CpioExtractor::new(&root);
        x.feed(&ar).unwrap();
        assert_eq!(x.finish().unwrap(), vec![root.join("a.txt"), root.join("é b.bin")]);
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"hello");
        assert!(odc_header("./big", S_IFREG, 1, 0, 1 << 33).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dvzip_frames() {
        assert_eq!(dvzip_header(0x8002_0000u32.to_be_bytes()).unwrap(), (0x20000, true));
        assert_eq!(dvzip_header(44u32.to_be_bytes()).unwrap(), (44, false));
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"070707abc").unwrap();
        assert_eq!(dvzip_payload(&z.finish().unwrap(), false).unwrap(), b"070707abc");
    }
}
