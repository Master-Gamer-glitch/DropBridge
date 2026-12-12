//! AirDrop sender: find nearby iPhones/Macs on AWDL and send them files or links.
//!
//! Modelled on OpenDrop's client (github.com/seemoo-lab/opendrop, opendrop/client.py):
//! HTTPS with this Mac's self-signed cert as client cert, binary plist bodies,
//! `POST /Discover` -> `ReceiverComputerName` (only when the receiver lets us see it, i.e.
//! it is in Everyone mode, since we have no Apple ID validation record), `POST /Ask` (answered
//! when the user taps Accept/Decline), then `POST /Upload` with a gzipped odc cpio archive as
//! `application/x-cpio`, on the same connection as the Ask. Links are an Ask with `Items` and
//! no Upload.

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::{airdrop, archive, bonjour, tls};

/// iPhones drop off AWDL for a moment now and then; report them gone only after this long.
const LOST_GRACE: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(10);
/// The Ask is answered only when the user taps Accept or Decline.
const ASK_TIMEOUT: Duration = Duration::from_secs(150);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// After the last upload byte: the receiver unpacks before it answers.
const UPLOAD_REPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// Shown by receivers that use the model for the sender's icon; unknown models get a generic one.
const SENDER_MODEL: &str = "DropBridge";

/// An AirDrop receiver found on AWDL.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// Bonjour instance name; iPhones use their 12-hex sender id.
    pub id: String,
    pub host: String,
    /// Link-local, with awdl0's scope id.
    pub addr: SocketAddrV6,
    /// TXT `flags` (receiver capabilities), 0 if missing.
    pub flags: u32,
}

#[derive(Debug)]
pub enum Event {
    Found(Target),
    Lost { id: String },
}

/// Browse `_airdrop._tcp` on AWDL. This Mac's own sharingd and DropBridge's own peers (they
/// resolve to this Mac's awdl0 address or a `dropbridge-` host) are skipped, as are instances
/// `ignore` matches. `Found` is sent again when a target's address changes.
pub fn browse(ignore: impl Fn(&str) -> bool + Send + 'static) -> Result<mpsc::Receiver<Event>> {
    let mut raw = bonjour::browse("_airdrop._tcp")?;
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut known: HashMap<String, Target> = HashMap::new();
        let mut leaving: HashMap<String, Instant> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            let out = tokio::select! {
                ev = raw.recv() => match ev {
                    Some(bonjour::Browsed::Found { name, host, addr, txt }) => {
                        if ours(&name, &host, &addr, bonjour::awdl_address(), &ignore) {
                            continue;
                        }
                        let flags = bonjour::txt_value(&txt, "flags").and_then(|f| f.parse().ok()).unwrap_or(0);
                        let t = Target { id: name.clone(), host, addr, flags };
                        leaving.remove(&name);
                        if known.get(&name) == Some(&t) {
                            continue;
                        }
                        known.insert(name, t.clone());
                        Event::Found(t)
                    }
                    Some(bonjour::Browsed::Lost { name }) => {
                        if known.contains_key(&name) {
                            leaving.insert(name, Instant::now());
                        }
                        continue;
                    }
                    None => return,
                },
                _ = tick.tick() => {
                    let gone: Vec<String> = leaving.iter().filter(|(_, t)| t.elapsed() >= LOST_GRACE).map(|(n, _)| n.clone()).collect();
                    for id in gone {
                        leaving.remove(&id);
                        known.remove(&id);
                        if tx.send(Event::Lost { id }).await.is_err() {
                            return;
                        }
                    }
                    continue;
                }
            };
            if tx.send(out).await.is_err() {
                return; // dropping `raw` stops the browse thread
            }
        }
    });
    Ok(rx)
}

/// This Mac's own services: sharingd and DropBridge's peers all point at our awdl0 address.
fn ours(name: &str, host: &str, addr: &SocketAddrV6, own: Option<std::net::Ipv6Addr>, ignore: &dyn Fn(&str) -> bool) -> bool {
    Some(*addr.ip()) == own || host.starts_with("dropbridge-") || ignore(name)
}

/// A file to offer in an Ask.
#[derive(Debug, Clone, PartialEq)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    /// Uniform Type Identifier; decides which app opens it on the iPhone (Photos for images).
    pub uti: String,
}

impl FileInfo {
    /// A file that isn't on disk yet, e.g. announced by a Quick Share sender.
    pub fn new(name: &str, size: u64) -> Self {
        Self { name: name.to_string(), size, uti: uti(name).into() }
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let name = file_name(path)?;
        let size = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?.len();
        Ok(Self { uti: uti(&name).into(), name, size })
    }
}

/// What an Ask offers.
#[derive(Debug, Clone, PartialEq)]
pub enum Offer {
    Files(Vec<FileInfo>),
    Links(Vec<String>),
}

/// This Mac as an AirDrop sender: TLS identity and a stable sender id. Cheap to clone.
#[derive(Clone)]
pub struct Sender {
    tls: TlsConnector,
    /// 12 hex digits, like the `SenderID` iPhones send.
    pub id: String,
}

impl Sender {
    /// Uses the receivers' cert in `dir` and keeps the sender id next to it.
    pub fn load(dir: &Path) -> Result<Self> {
        let tls = tls::connector()?;
        let path = dir.join("airdrop-sender-id");
        let id = match std::fs::read_to_string(&path) {
            Ok(s) if is_sender_id(s.trim()) => s.trim().to_string(),
            _ => {
                let mut b = [0u8; 6];
                std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
                let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
                std::fs::write(&path, &id)?;
                id
            }
        };
        Ok(Self { tls, id })
    }
}

fn is_sender_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

type Conn = BufReader<TlsStream<TcpStream>>;

/// One HTTPS connection to a receiver, opened on first use and reopened if it was closed.
/// Ask and Upload must share one (OpenDrop does the same), so use one session per transfer.
pub struct Session {
    sender: Sender,
    target: Target,
    conn: Option<Conn>,
    /// SenderID in the Ask. Receivers match it against the AirDrop services they see nearby.
    id: String,
    /// The Ask's TransferID; the Upload repeats it in a header.
    transfer: String,
}

impl Session {
    pub fn new(sender: &Sender, target: &Target) -> Self {
        Self { sender: sender.clone(), target: target.clone(), conn: None, id: sender.id.clone(), transfer: String::new() }
    }

    /// Ask as the AirDrop service `id` this Mac advertises, so the receiver finds the sender.
    pub fn as_service(mut self, id: Option<String>) -> Self {
        if let Some(id) = id {
            self.id = id;
        }
        self
    }

    /// The receiver's name, or None when it doesn't show itself to us (not in Everyone mode).
    pub async fn discover(&mut self) -> Result<Option<String>> {
        let (status, body) = self.post("/Discover", &discover_body()?, DISCOVER_TIMEOUT).await?;
        // sharingd tears the connection down after answering a Discover; the Ask needs a new one.
        self.conn = None;
        Ok(receiver_name(status, &body))
    }

    /// Ask the receiver to accept; waits for the user's answer. True if accepted.
    pub async fn ask(&mut self, sender_name: &str, offer: &Offer) -> Result<bool> {
        self.transfer = transfer_id()?;
        let body = ask_body(&self.id, &self.transfer, sender_name, offer)?;
        let (status, _) = self.post("/Ask", &body, ASK_TIMEOUT).await?;
        Ok(status == 200)
    }

    /// Send the files of an accepted Ask, in the same order and with the same names.
    pub async fn upload(&mut self, files: &[PathBuf]) -> Result<()> {
        let result = self.upload_inner(files).await;
        if result.is_err() {
            self.conn = None;
        }
        result
    }

    async fn upload_inner(&mut self, files: &[PathBuf]) -> Result<()> {
        let host = self.host_header();
        let mut total = 0;
        for path in files {
            total += tokio::fs::metadata(path).await.with_context(|| format!("reading {}", path.display()))?.len();
        }
        // sharingd refuses an upload without TotalBytes, and matches TransferID with the Ask's.
        let transfer = if self.transfer.is_empty() { String::new() } else { format!("TransferID: {}\r\n", self.transfer) };
        let conn = self.conn().await?;
        let head = format!(
            "POST /Upload HTTP/1.1\r\nHost: {host}\r\n{COMMON_HEADERS}TotalBytes: {total}\r\n{transfer}Content-Type: application/x-cpio\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        write(conn, head.as_bytes()).await?;
        // Streamed in chunks, so big videos are never held in memory.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut buf = vec![0u8; 128 * 1024];
        for (i, path) in files.iter().enumerate() {
            let mut f = tokio::fs::File::open(path).await.with_context(|| format!("opening {}", path.display()))?;
            let meta = f.metadata().await?;
            if !meta.is_file() {
                bail!("{} is not a file", path.display());
            }
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            let name = format!("./{}", file_name(path)?);
            gz.write_all(&archive::odc_header(&name, 0o100644, i as u32 + 1, mtime, meta.len())?)?;
            let mut left = meta.len();
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want]).await?;
                if n == 0 {
                    bail!("{} shrank while sending", path.display());
                }
                left -= n as u64;
                gz.write_all(&buf[..n])?;
                if gz.get_ref().len() >= 64 * 1024 {
                    chunk(conn, &std::mem::take(gz.get_mut())).await?;
                }
            }
        }
        gz.write_all(&archive::odc_trailer())?;
        chunk(conn, &gz.finish()?).await?;
        write(conn, b"0\r\n\r\n").await?;
        let (status, _) = self.response(UPLOAD_REPLY_TIMEOUT).await?;
        if status != 200 {
            bail!("receiver answered the upload with HTTP {status}");
        }
        Ok(())
    }

    async fn post(&mut self, path: &str, body: &[u8], wait: Duration) -> Result<(u16, Vec<u8>)> {
        let result = async {
            let host = self.host_header();
            let conn = self.conn().await?;
            let head = format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\n{COMMON_HEADERS}Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            write(conn, head.as_bytes()).await?;
            write(conn, body).await?;
            self.response(wait).await
        }
        .await;
        if result.is_err() {
            self.conn = None; // don't reuse a connection in an unknown state
        }
        result.with_context(|| format!("{path} to {}", self.target.id))
    }

    async fn response(&mut self, wait: Duration) -> Result<(u16, Vec<u8>)> {
        let conn = self.conn.as_mut().context("not connected")?;
        let read = async {
            let head = airdrop::read_head(conn).await?.context("receiver closed the connection")?;
            let status: u16 = head.path.parse().with_context(|| format!("bad status {:?}", head.path))?;
            let body = airdrop::Body::new(&head)?.read_all(conn).await?;
            let close = head.header("Connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
            anyhow::Ok((status, body, close))
        };
        let (status, body, close) = timeout(wait, read).await.context("no answer from the receiver")??;
        if close {
            self.conn = None;
        }
        Ok((status, body))
    }

    fn host_header(&self) -> String {
        format!("{}:{}", self.target.host.trim_end_matches('.'), self.target.addr.port())
    }

    async fn conn(&mut self) -> Result<&mut Conn> {
        if self.conn.is_none() {
            self.conn = Some(BufReader::new(connect(&self.sender.tls, &self.target.addr).await?));
        }
        Ok(self.conn.as_mut().unwrap())
    }
}

/// Discover on a fresh connection: the receiver's name if it shows itself to us.
pub async fn discover(sender: &Sender, target: &Target) -> Result<Option<String>> {
    Session::new(sender, target).discover().await
}

/// OpenDrop's request headers, minus `Accept-Encoding` (we don't decode compressed replies).
const COMMON_HEADERS: &str = "Connection: keep-alive\r\nAccept: */*\r\nUser-Agent: AirDrop/1.0\r\nAccept-Language: en-us\r\n";

async fn connect(tls: &TlsConnector, addr: &SocketAddrV6) -> Result<TlsStream<TcpStream>> {
    let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    airdrop::recv_anyif(&s)?;
    s.set_nonblocking(true)?;
    let sock = TcpSocket::from_std_stream(std::net::TcpStream::from(s));
    let tcp = timeout(CONNECT_TIMEOUT, sock.connect(SocketAddr::V6(*addr)))
        .await
        .context("connect timed out")?
        .with_context(|| format!("connecting to {addr}"))?;
    tcp.set_nodelay(true)?;
    // An IP name: no SNI is sent, as with OpenDrop (Python sends none for IP literals).
    let name = rustls::pki_types::ServerName::IpAddress(IpAddr::V6(*addr.ip()).into());
    timeout(CONNECT_TIMEOUT, tls.connect(name, tcp)).await.context("TLS handshake timed out")?.context("TLS handshake")
}

async fn write(conn: &mut Conn, data: &[u8]) -> Result<()> {
    let w = conn.get_mut();
    timeout(WRITE_TIMEOUT, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .context("write timed out")??;
    Ok(())
}

async fn chunk(conn: &mut Conn, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(()); // an empty chunk would end the body
    }
    write(conn, format!("{:x}\r\n", data.len()).as_bytes()).await?;
    write(conn, data).await?;
    write(conn, b"\r\n").await
}

fn file_name(path: &Path) -> Result<String> {
    let name = path.file_name().and_then(|n| n.to_str()).with_context(|| format!("no usable file name in {}", path.display()))?;
    Ok(name.to_string())
}

fn plist_bytes(dict: plist::Dictionary) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    plist::Value::Dictionary(dict).to_writer_binary(&mut out)?;
    Ok(out)
}

/// Empty: `SenderRecordData` (an Apple-signed validation record) only matters for Contacts mode.
fn discover_body() -> Result<Vec<u8>> {
    plist_bytes(plist::Dictionary::new())
}

fn receiver_name(status: u16, body: &[u8]) -> Option<String> {
    if status != 200 {
        return None;
    }
    let plist::Value::Dictionary(d) = plist::from_bytes(body).ok()? else { return None };
    d.get("ReceiverComputerName")?.as_string().map(str::to_string).filter(|n| !n.is_empty())
}

/// A random UUID, upper case like sharingd's.
fn transfer_id() -> Result<String> {
    let mut b = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// Keys as in OpenDrop's `send_ask`, plus `FileSize`, which iPhones send too.
fn ask_body(sender_id: &str, transfer_id: &str, sender_name: &str, offer: &Offer) -> Result<Vec<u8>> {
    use plist::Value as V;
    let name: String = sender_name.chars().filter(|c| !c.is_control()).collect();
    let mut d = plist::Dictionary::new();
    d.insert("SenderComputerName".into(), V::String(name.trim().into()));
    d.insert("BundleID".into(), V::String("com.apple.finder".into()));
    d.insert("SenderModelName".into(), V::String(SENDER_MODEL.into()));
    d.insert("SenderID".into(), V::String(sender_id.into()));
    d.insert("ConvertMediaFormats".into(), V::Boolean(false));
    // Every Ask from a real iPhone or Mac carries these two.
    let mut transfer = plist::Dictionary::new();
    transfer.insert("id".into(), V::String(transfer_id.into()));
    d.insert("TransferID".into(), V::Dictionary(transfer));
    let kind = if matches!(offer, Offer::Links(_)) { "links" } else { "files" };
    d.insert("TransferType".into(), V::Dictionary([(kind.to_string(), V::Dictionary(plist::Dictionary::new()))].into_iter().collect()));
    match offer {
        Offer::Links(links) => {
            d.insert("Items".into(), V::Array(links.iter().map(|l| V::String(l.clone())).collect()));
        }
        Offer::Files(files) => {
            let entry = |f: &FileInfo| {
                let mut e = plist::Dictionary::new();
                e.insert("FileName".into(), V::String(f.name.clone()));
                e.insert("FileType".into(), V::String(f.uti.clone()));
                e.insert("FileSize".into(), V::Integer(f.size.into()));
                e.insert("FileBomPath".into(), V::String(format!("./{}", f.name)));
                e.insert("FileIsDirectory".into(), V::Boolean(false));
                e.insert("ConvertMediaFormats".into(), V::Integer(0.into()));
                V::Dictionary(e)
            };
            d.insert("Files".into(), V::Array(files.iter().map(entry).collect()));
        }
    }
    plist_bytes(d)
}

/// UTI by extension; `public.content` (OpenDrop's default) for anything else.
fn uti(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "public.jpeg",
        "png" => "public.png",
        "gif" => "com.compuserve.gif",
        "heic" => "public.heic",
        "heif" => "public.heif",
        "webp" => "org.webmproject.webp",
        "mp4" => "public.mpeg-4",
        "m4v" => "com.apple.m4v-video",
        "mov" => "com.apple.quicktime-movie",
        "3gp" => "public.3gpp",
        "mp3" => "public.mp3",
        "m4a" => "com.apple.m4a-audio",
        "wav" => "com.microsoft.waveform-audio",
        "pdf" => "com.adobe.pdf",
        "txt" => "public.plain-text",
        "vcf" => "public.vcard",
        "zip" => "public.zip-archive",
        "apk" => "com.android.package-archive",
        _ => "public.content",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn ask_plist_for_files_and_links() {
        let files = Offer::Files(vec![FileInfo { name: "IMG 1.jpg".into(), size: 1234, uti: uti("IMG 1.jpg").into() }]);
        let v: plist::Value = plist::from_bytes(&ask_body("0123456789ab", "T", "Galaxy\nTab ", &files).unwrap()).unwrap();
        let d = v.as_dictionary().unwrap();
        assert_eq!(d["SenderComputerName"].as_string(), Some("GalaxyTab"));
        assert_eq!(d["SenderID"].as_string(), Some("0123456789ab"));
        assert_eq!(d["BundleID"].as_string(), Some("com.apple.finder"));
        let f = d["Files"].as_array().unwrap()[0].as_dictionary().unwrap();
        assert_eq!(f["FileName"].as_string(), Some("IMG 1.jpg"));
        assert_eq!(f["FileBomPath"].as_string(), Some("./IMG 1.jpg"));
        assert_eq!(f["FileType"].as_string(), Some("public.jpeg"));
        assert_eq!(f["FileSize"].as_unsigned_integer(), Some(1234));
        assert!(d.get("Items").is_none());

        let links = Offer::Links(vec!["https://example.com/".into()]);
        let v: plist::Value = plist::from_bytes(&ask_body("0123456789ab", "T", "Tab", &links).unwrap()).unwrap();
        let d = v.as_dictionary().unwrap();
        assert_eq!(d["Items"].as_array().unwrap()[0].as_string(), Some("https://example.com/"));
        assert!(d.get("Files").is_none());
    }

    #[test]
    fn discover_reply_name() {
        let mut d = plist::Dictionary::new();
        d.insert("ReceiverComputerName".into(), plist::Value::String("Anna's iPhone".into()));
        let body = plist_bytes(d).unwrap();
        assert_eq!(receiver_name(200, &body), Some("Anna's iPhone".into()));
        assert_eq!(receiver_name(401, &body), None);
        assert_eq!(receiver_name(200, &plist_bytes(plist::Dictionary::new()).unwrap()), None);
        assert_eq!(receiver_name(200, b""), None);
        let v: plist::Value = plist::from_bytes(&discover_body().unwrap()).unwrap();
        assert!(v.as_dictionary().unwrap().is_empty());
    }

    #[test]
    fn browse_skips_own_services() {
        let own = "fe80::1".parse::<Ipv6Addr>().unwrap();
        let phone = SocketAddrV6::new("fe80::2".parse().unwrap(), 8770, 0, 9);
        let mac = SocketAddrV6::new(own, 8770, 0, 9);
        let none = |_: &str| false;
        assert!(!ours("02dcd83a7595", "4C1F-uuid.local.", &phone, Some(own), &none));
        assert!(ours("a1b2c3d4e5f6", "4C1F-uuid.local.", &mac, Some(own), &none)); // this Mac's sharingd
        assert!(ours("0123456789ab", "dropbridge-0123456789ab.local.", &phone, None, &none));
        assert!(ours("02dcd83a7595", "x.local.", &phone, Some(own), &|n| n == "02dcd83a7595"));
    }

    #[test]
    fn txt_flags() {
        let txt = b"\x05a=b=c\x0cflags=111611";
        assert_eq!(bonjour::txt_value(txt, "flags"), Some("111611"));
        assert_eq!(bonjour::txt_value(txt, "a"), Some("b=c"));
        assert_eq!(bonjour::txt_value(b"\x09flags=1", "flags"), None); // cut short
    }

    #[test]
    fn utis() {
        assert_eq!(uti("a.JPG"), "public.jpeg");
        assert_eq!(uti("clip.mp4"), "public.mpeg-4");
        assert_eq!(uti("noext"), "public.content");
        assert!(is_sender_id("02dcd83a7595") && !is_sender_id("xyz"));
    }

    /// Discover, Ask and a streamed gzip/cpio Upload over real TLS to DropBridge's own receiver.
    #[tokio::test]
    async fn ask_and_upload_to_own_receiver() {
        let dir = std::env::temp_dir().join(format!("dropbridge-send-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.txt"), dir.join("b c.bin"));
        std::fs::write(&a, b"hello").unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect(); // several chunks
        std::fs::write(&b, &big).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let forward: airdrop::Forward = std::sync::Arc::new(move |payload, _| {
            let tx = tx.clone();
            Box::pin(async move {
                if let airdrop::Payload::Files(files) = payload {
                    let read = |f: &PathBuf| (f.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(f).unwrap());
                    tx.send(files.iter().map(read).collect::<Vec<_>>()).unwrap();
                }
                Ok(())
            })
        });
        let receiver = airdrop::Receiver { name: "Test".into(), model: "Android".into(), spool: dir.join("spool"), forward, nearby: None };
        let listener = airdrop::bind().unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(airdrop::serve(listener, tls::acceptor(&dir).unwrap(), std::sync::Arc::new(receiver)));

        let sender = Sender::load(&dir).unwrap();
        assert!(is_sender_id(&sender.id));
        assert_eq!(Sender::load(&dir).unwrap().id, sender.id); // stable
        let target = Target { id: "t".into(), host: "localhost.".into(), addr: SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0), flags: 0 };
        let mut s = Session::new(&sender, &target);
        assert_eq!(s.discover().await.unwrap(), Some("Test".into()));
        let files = [a, b];
        let offer = Offer::Files(files.iter().map(|p| FileInfo::from_path(p).unwrap()).collect());
        assert!(s.ask("Tab", &offer).await.unwrap());
        s.upload(&files).await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), vec![("a.txt".into(), b"hello".to_vec()), ("b c.bin".into(), big)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Live, read-only: browse AWDL for a while and send `/Discover` (shows nothing on the
    /// receiver) to whatever turns up. `cargo test live_discover -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn live_discover() {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let sender = Sender::load(&home.join("Library/Application Support/dropbridge")).unwrap();
        println!("sender id {}", sender.id);
        let mut rx = browse(|_| false).unwrap();
        let end = tokio::time::Instant::now() + Duration::from_secs(20);
        while let Ok(Some(ev)) = tokio::time::timeout_at(end, rx.recv()).await {
            println!("{ev:?}");
            if let Event::Found(t) = ev {
                match discover(&sender, &t).await {
                    Ok(name) => println!("  /Discover {} -> {name:?}", t.id),
                    Err(e) => println!("  /Discover {} failed: {e:#}", t.id),
                }
            }
        }
    }
}
