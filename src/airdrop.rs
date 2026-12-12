//! A fake AirDrop receiver: Finder sees it as a nearby device and sends files to it.
//!
//! Protocol (as spoken by macOS 26 sharingd): HTTPS on AWDL, chunked request bodies,
//! `POST /Discover` -> name, `POST /Ask` -> accept, `POST /Upload` -> dvzip/cpio stream.
//! A link comes as an `/Ask` with `Items` (URL strings) and no `Files`, and no `/Upload` follows.
//! Nearby iPhones and Macs reach the receiver over AWDL too (`Nearby`): their files go to the
//! phone like this Mac's, and the phone's Quick Share prompt decides.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::archive::{self, CpioExtractor};

/// What a sender dropped on a receiver.
#[derive(Debug, PartialEq)]
pub enum Payload {
    Files(Vec<PathBuf>),
    Links(Vec<String>),
}

/// Called with what was received and, for a nearby device, its name; resolves when the real
/// device accepted it.
pub type Forward =
    Arc<dyn Fn(Payload, Option<String>) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

pub struct Receiver {
    /// Shown under the icon in Finder.
    pub name: String,
    pub model: String,
    pub spool: PathBuf,
    pub forward: Forward,
    /// None: serve only this Mac's Finder.
    pub nearby: Option<Nearby>,
}

/// Nearby senders: the phone's own Quick Share prompt accepts or declines. Only one of their
/// transfers runs per phone at a time, so a stranger can't queue prompts or fill the spool.
/// Every nearby sender's name by address, across phones: an iPhone that AirDropped to one is
/// shown under that name when it is bridged the other way (it won't tell strangers its name).
static SEEN: Mutex<Option<HashMap<IpAddr, String>>> = Mutex::new(None);

/// Fires when a nearby device AirDrops through this Mac: it's in reach, so look for it.
pub(crate) static NEARBY_SEEN: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) fn seen_name(ip: IpAddr) -> Option<String> {
    SEEN.lock().unwrap().as_ref()?.get(&ip).cloned()
}

/// Each phone's AirDrop service tag, by its IP. Relaying from that phone to an iPhone, the Ask
/// says it's from this service: the iPhone only takes an Ask whose SenderID it can find nearby.
static TAGS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

pub(crate) fn set_tag(key: &str, tag: &str) {
    TAGS.lock().unwrap().get_or_insert_with(HashMap::new).insert(key.to_string(), tag.to_string());
}

pub(crate) fn tag(key: &str) -> Option<String> {
    TAGS.lock().unwrap().as_ref()?.get(key).cloned()
}

#[derive(Default)]
pub struct Nearby {
    busy: AtomicBool,
    /// Sender address -> the name its last Ask gave, so the phone can show who sent the upload.
    names: Mutex<HashMap<IpAddr, String>>,
}

impl Nearby {
    fn remember(&self, ip: IpAddr, name: String) {
        let mut names = self.names.lock().unwrap();
        if names.len() >= 64 {
            names.clear(); // bounded: senders come and go
        }
        names.insert(ip, name.clone());
        let mut seen = SEEN.lock().unwrap();
        let seen = seen.get_or_insert_with(HashMap::new);
        if seen.len() >= 64 {
            seen.clear();
        }
        seen.insert(ip, name);
        NEARBY_SEEN.notify_one();
    }

    fn name(&self, ip: IpAddr) -> String {
        self.names.lock().unwrap().get(&ip).cloned().unwrap_or_else(|| sender_name(""))
    }

    fn claim(&self) -> Option<Claim<'_>> {
        // Lazy: a Claim built and dropped when busy would free the phone.
        (!self.busy.swap(true, Ordering::AcqRel)).then(|| Claim(&self.busy))
    }
}

/// A running nearby transfer; frees the phone for the next one when dropped.
struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Lets a listener accept connections arriving over AWDL (SO_RECV_ANYIF).
const SO_RECV_ANYIF: libc::c_int = 0x1104;

pub fn bind() -> Result<TcpListener> {
    let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    s.set_only_v6(true)?;
    recv_anyif(&s)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    s.listen(16)?;
    s.set_nonblocking(true)?;
    Ok(TcpListener::from_std(s.into())?)
}

/// AWDL is a restricted interface: sockets talking over it, either way, need SO_RECV_ANYIF.
pub(crate) fn recv_anyif(s: &Socket) -> Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: setsockopt with a valid fd and an int-sized option value.
    let rc = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(s),
            libc::SOL_SOCKET,
            SO_RECV_ANYIF,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("SO_RECV_ANYIF");
    }
    Ok(())
}

pub async fn serve(listener: TcpListener, tls: TlsAcceptor, rx: Arc<Receiver>) {
    loop {
        let (tcp, from) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                log::warn!("accept: {e}");
                continue;
            }
        };
        // AWDL reaches nearby iPhones and Macs too. Without `nearby` they are refused, which also
        // keeps the phone out of their AirDrop list; with it, they must be allowed per transfer.
        let own = from.ip().is_loopback() || matches!(from.ip(), IpAddr::V6(ip) if Some(ip) == crate::bonjour::awdl_address());
        if !own && rx.nearby.is_none() {
            log::debug!("ignoring AirDrop connection from another device at {from}");
            continue;
        }
        let remote = (!own).then(|| from.ip());
        let (tls, rx) = (tls.clone(), rx.clone());
        tokio::spawn(async move {
            match tls.accept(tcp).await {
                Ok(stream) => {
                    if let Err(e) = handle(stream, &rx, remote).await {
                        log::warn!("AirDrop connection from {from}: {e:#}");
                    }
                }
                Err(e) => log::debug!("TLS handshake from {from}: {e}"),
            }
        });
    }
}

/// An HTTP head. `airdrop_send` reads responses with it too: `path` is then the status code.
pub(crate) struct Request {
    pub(crate) path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// `remote`: the sender's address when it is another device, not this Mac.
async fn handle<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(stream: S, rx: &Receiver, remote: Option<IpAddr>) -> Result<()> {
    let mut conn = BufReader::new(stream);
    loop {
        let Some(req) = read_head(&mut conn).await? else { return Ok(()) };
        let mut body = Body::new(&req)?;
        log::debug!("{} {}", rx.name, req.path);
        let (status, reply) = match req.path.as_str() {
            "/Discover" => {
                body.drain(&mut conn).await?;
                (200, discover_reply(rx)?)
            }
            "/Ask" => {
                let raw = body.read_all(&mut conn).await?;
                if log::log_enabled!(log::Level::Debug) {
                    if let Ok(v) = plist::from_bytes::<plist::Value>(&raw) {
                        log::debug!("{} ask: {}", rx.name, outline(&v, 0));
                    }
                }
                let ask = parse_ask(&raw).unwrap_or_default();
                log_ask(&ask, &rx.name, remote);
                let from = remote.map(|_| sender_name(&ask.from));
                if let (Some(ip), Some(n), Some(from)) = (remote, &rx.nearby, &from) {
                    n.remember(ip, from.clone());
                }
                let reply = plist_bytes(plist_dict(&[("ReceiverComputerName", &rx.name), ("ReceiverModelName", &rx.model)]))?;
                // A nearby sender's link goes out now, so it needs the phone free now.
                let link_only = ask.files == 0 && !ask.links.is_empty();
                let claim = remote.and(rx.nearby.as_ref()).filter(|_| link_only).and_then(Nearby::claim);
                let refused = remote.is_some() && (rx.nearby.is_none() || (ask.files == 0 && claim.is_none()));
                if refused {
                    (403, Vec::new()) // senders treat any non-200 Ask as declined
                } else if ask.files > 0 || ask.links.is_empty() {
                    (200, reply)
                } else if let Err(e) = send_links(&ask.links, rx, from).await {
                    // Links get no /Upload, so they are forwarded now and the phone's answer is the Ask's.
                    log::warn!("link to {} failed: {e:#}", rx.name);
                    (500, Vec::new()) // the body was read, so the connection stays usable
                } else {
                    (200, reply)
                }
            }
            "/Upload" if remote.is_some() => {
                let nearby = rx.nearby.as_ref();
                let claim = nearby.and_then(Nearby::claim);
                if claim.is_none() {
                    log::info!("refused an upload to {} from {remote:?}: nearby sending is off or busy", rx.name);
                    respond(conn.get_mut(), 403, &[], true).await?; // body left unread: close
                    return Ok(());
                }
                let from = remote.zip(nearby).map(|(ip, n)| n.name(ip));
                match upload(&req, &mut body, &mut conn, rx, from).await {
                    Ok(()) => (200, Vec::new()),
                    Err(e) => {
                        log::warn!("transfer to {} from {remote:?} failed: {e:#}", rx.name);
                        respond(conn.get_mut(), 500, &[], true).await?;
                        return Ok(());
                    }
                }
            }
            "/Upload" => match upload(&req, &mut body, &mut conn, rx, None).await {
                Ok(()) => (200, Vec::new()),
                Err(e) => {
                    log::warn!("transfer to {} failed: {e:#}", rx.name);
                    // Finder shows "Failed"; the connection may hold unread body bytes.
                    respond(conn.get_mut(), 500, &[], true).await?;
                    return Ok(());
                }
            },
            _ => {
                body.drain(&mut conn).await?;
                (404, Vec::new())
            }
        };
        let close = req.header("Connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        respond(conn.get_mut(), status, &reply, close).await?;
        if close {
            return Ok(());
        }
    }
}

async fn upload<R: AsyncBufRead + Unpin>(
    req: &Request,
    body: &mut Body,
    conn: &mut R,
    rx: &Receiver,
    from: Option<String>,
) -> Result<()> {
    let ctype = req.header("Content-Type").unwrap_or_default().to_ascii_lowercase();
    let id = req.header("TransferID").unwrap_or("upload").replace(['/', '.'], "_");
    let dir = rx.spool.join(&id);
    let zips = rx.spool.join(format!("{id}.zips"));
    let result = async {
        tokio::fs::create_dir_all(&dir).await?;
        let files = receive(&ctype, body, conn, &dir).await?;
        log::info!("received {} file(s) for {}, forwarding", files.len(), rx.name);
        // Quick Share has no folders: each folder goes as one zip.
        let (root, out) = (dir.clone(), zips.clone());
        let files = tokio::task::spawn_blocking(move || archive::zip_folders(&root, files, &out)).await??;
        (rx.forward)(Payload::Files(files), from).await
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let _ = tokio::fs::remove_dir_all(&zips).await;
    result
}

/// Longest sender name, in UTF-8 bytes, that a phone accepted in testing: a Galaxy Tab
/// hung up during the handshake on 36-byte names and took 22. The exact limit is unknown.
const MAX_SENDER_BYTES: usize = 22;

/// A nearby sender's name for the phone's prompt. It comes from the sender, so control
/// characters are dropped, and it is cut to what phones accept.
pub(crate) fn sender_name(raw: &str) -> String {
    let name: String = raw.chars().filter(|c| !c.is_control()).collect();
    let name = name.trim();
    if name.is_empty() || name == "?" {
        return "A nearby device".into();
    }
    if name.len() <= MAX_SENDER_BYTES {
        return name.to_string();
    }
    let room = MAX_SENDER_BYTES - '…'.len_utf8();
    let cut = name.char_indices().map(|(i, c)| i + c.len_utf8()).take_while(|&end| end <= room).last().unwrap_or(0);
    format!("{}…", name[..cut].trim_end())
}

/// Links go to the phone as Quick Share links, so it offers to open them.
async fn send_links(links: &[String], rx: &Receiver, from: Option<String>) -> Result<()> {
    log::info!("forwarding {} link(s) to {}", links.len(), rx.name);
    (rx.forward)(Payload::Links(links.to_vec()), from).await
}

async fn receive<R: AsyncBufRead + Unpin>(
    ctype: &str,
    body: &mut Body,
    conn: &mut R,
    dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut cpio = CpioExtractor::new(dir);
    match ctype {
        "application/x-dvzip" => loop {
            let mut hdr = [0u8; 4];
            if !body.read_exact_or_eof(conn, &mut hdr).await? {
                break;
            }
            let (len, stored) = archive::dvzip_header(hdr)?;
            let mut payload = vec![0u8; len];
            if !body.read_exact_or_eof(conn, &mut payload).await? {
                bail!("upload ended mid-frame");
            }
            cpio.feed(&archive::dvzip_payload(&payload, stored)?)?;
        },
        "application/x-cpio" => {
            let mut buf = vec![0u8; 64 * 1024];
            let mut n = body.read(conn, &mut buf).await?;
            if buf[..n].starts_with(&[0x1f, 0x8b]) {
                // Gzipped, as OpenDrop and `airdrop_send` upload it.
                let mut gz = flate2::write::GzDecoder::new(archive::Feed(cpio));
                while n > 0 {
                    std::io::Write::write_all(&mut gz, &buf[..n]).context("bad gzip upload")?;
                    n = body.read(conn, &mut buf).await?;
                }
                cpio = gz.finish().context("bad gzip upload")?.0;
            } else {
                while n > 0 {
                    cpio.feed(&buf[..n])?;
                    n = body.read(conn, &mut buf).await?;
                }
            }
        }
        other => bail!("unsupported upload type {other:?}"),
    }
    cpio.finish()
}

pub(crate) async fn read_head<R: AsyncBufRead + Unpin>(conn: &mut R) -> Result<Option<Request>> {
    let mut line = String::new();
    if conn.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(_method), Some(path)) = (parts.next(), parts.next()) else {
        bail!("bad request line {line:?}");
    };
    let path = path.to_string();
    let mut headers = Vec::new();
    loop {
        line.clear();
        if conn.read_line(&mut line).await? == 0 {
            bail!("connection closed in headers");
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if headers.len() > 100 {
            bail!("too many headers");
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(Some(Request { path, headers }))
}

/// Request body reader for `Transfer-Encoding: chunked` or `Content-Length`.
pub(crate) enum Body {
    Chunked { left: u64, done: bool },
    Length(u64),
}

const MAX_SMALL_BODY: usize = 16 << 20;

impl Body {
    pub(crate) fn new(req: &Request) -> Result<Self> {
        if req.header("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            return Ok(Body::Chunked { left: 0, done: false });
        }
        let len = req.header("Content-Length").map(str::parse).transpose()?.unwrap_or(0);
        Ok(Body::Length(len))
    }

    async fn read<R: AsyncBufRead + Unpin>(&mut self, conn: &mut R, buf: &mut [u8]) -> Result<usize> {
        let left = match self {
            Body::Length(left) => left,
            Body::Chunked { done: true, .. } => return Ok(0),
            Body::Chunked { left, done } => {
                if *left == 0 {
                    let mut line = String::new();
                    conn.read_line(&mut line).await?;
                    let size = line.trim().split(';').next().unwrap_or_default();
                    *left = u64::from_str_radix(size, 16).with_context(|| format!("bad chunk size {line:?}"))?;
                    if *left == 0 {
                        *done = true;
                        // Trailers (normally none) end with an empty line.
                        loop {
                            line.clear();
                            if conn.read_line(&mut line).await? == 0 || line.trim().is_empty() {
                                break;
                            }
                        }
                        return Ok(0);
                    }
                }
                left
            }
        };
        if *left == 0 {
            return Ok(0);
        }
        let want = (*left).min(buf.len() as u64) as usize;
        let n = conn.read(&mut buf[..want]).await?;
        if n == 0 {
            bail!("connection closed mid-body");
        }
        *left -= n as u64;
        if *left == 0 && matches!(self, Body::Chunked { .. }) {
            let mut crlf = String::new();
            conn.read_line(&mut crlf).await?;
        }
        Ok(n)
    }

    /// Fill `buf` completely; false if the body ended before any byte was read.
    async fn read_exact_or_eof<R: AsyncBufRead + Unpin>(&mut self, conn: &mut R, buf: &mut [u8]) -> Result<bool> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read(conn, &mut buf[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                bail!("body ended mid-record");
            }
            filled += n;
        }
        Ok(true)
    }

    pub(crate) async fn read_all<R: AsyncBufRead + Unpin>(&mut self, conn: &mut R) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = self.read(conn, &mut buf).await?;
            if n == 0 {
                return Ok(out);
            }
            if out.len() + n > MAX_SMALL_BODY {
                bail!("request body too large");
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    async fn drain<R: AsyncBufRead + Unpin>(&mut self, conn: &mut R) -> Result<()> {
        self.read_all(conn).await.map(drop)
    }
}

async fn respond<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, status: u16, body: &[u8], close: bool) -> Result<()> {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await?;
    Ok(())
}

fn plist_dict(pairs: &[(&str, &str)]) -> plist::Dictionary {
    pairs.iter().map(|(k, v)| (k.to_string(), plist::Value::String(v.to_string()))).collect()
}

fn plist_bytes(dict: plist::Dictionary) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    plist::Value::Dictionary(dict).to_writer_binary(&mut out)?;
    Ok(out)
}

fn discover_reply(rx: &Receiver) -> Result<Vec<u8>> {
    let mut d = plist_dict(&[("ReceiverComputerName", &rx.name), ("ReceiverModelName", &rx.model)]);
    // No codec support advertised, so senders convert HEIC/HEVC to JPEG/H.264 for Android.
    d.insert("ReceiverMediaCapabilities".into(), plist::Value::Data(br#"{"Version":1}"#.to_vec()));
    plist_bytes(d)
}

/// Caps on what an Ask may make us forward (the Ask body itself is capped by MAX_SMALL_BODY).
const MAX_LINKS: usize = 20;
const MAX_LINK_LEN: usize = 8 * 1024;

#[derive(Debug, Default, PartialEq)]
struct Ask {
    from: String,
    files: usize,
    links: Vec<String>,
    /// Top-level keys, logged when the Ask holds nothing we understand.
    keys: Vec<String>,
}

/// A plist's shape for the debug log: data is shown by size, long strings are cut.
fn outline(v: &plist::Value, depth: usize) -> String {
    use plist::Value as V;
    if depth > 6 {
        return "…".into();
    }
    match v {
        V::Dictionary(d) => {
            let items: Vec<String> = d.iter().take(40).map(|(k, v)| format!("{k}: {}", outline(v, depth + 1))).collect();
            format!("{{{}}}", items.join(", "))
        }
        V::Array(a) => {
            let items: Vec<String> = a.iter().take(10).map(|v| outline(v, depth + 1)).collect();
            let more = if a.len() > 10 { format!(", … {} more", a.len() - 10) } else { String::new() };
            format!("[{}{more}]", items.join(", "))
        }
        V::Data(d) => format!("<{} bytes>", d.len()),
        V::String(s) => format!("{:?}", s.chars().take(200).collect::<String>()),
        other => format!("{other:?}"),
    }
}

fn parse_ask(body: &[u8]) -> Option<Ask> {
    let plist::Value::Dictionary(d) = plist::from_bytes::<plist::Value>(body).ok()? else { return None };
    let links = d.get("Items").and_then(|v| v.as_array()).into_iter().flatten();
    // Drop rather than truncate: a cut URL is wrong. Control chars would break one-per-line.
    let links = links
        .filter_map(|v| v.as_string())
        .map(str::trim)
        .map(trim_encoded_space)
        .filter(|u| !u.is_empty() && u.len() <= MAX_LINK_LEN && !u.chars().any(char::is_control));
    Some(Ask {
        from: d.get("SenderComputerName").and_then(|v| v.as_string()).unwrap_or("?").to_string(),
        files: d.get("Files").and_then(|v| v.as_array()).map_or(0, Vec::len),
        links: links.take(MAX_LINKS).map(str::to_string).collect(),
        keys: d.keys().take(20).cloned().collect(),
    })
}

fn log_ask(ask: &Ask, to: &str, remote: Option<IpAddr>) {
    let Ask { files, links, keys, .. } = ask;
    let from = match remote {
        Some(ip) => format!("nearby {:?} ({ip})", ask.from),
        None => ask.from.clone(),
    };
    match (files, links.len()) {
        (0, 0) => log::info!("{from} sent {to} an ask with nothing to forward (keys: {})", keys.join(", ")),
        (0, n) => log::info!("{from} wants to send {n} link(s) to {to}"),
        (f, 0) => log::info!("{from} wants to send {f} file(s) to {to}"),
        (f, n) => log::warn!("{from} wants to send {f} file(s) and {n} link(s) to {to}; only the files are forwarded"),
    }
}

/// Drops encoded whitespace some apps leave at the end of a shared URL ("…/page%0A"),
/// which would otherwise point at another page.
fn trim_encoded_space(url: &str) -> &str {
    let mut u = url;
    while let Some(rest) = ["%0A", "%0D", "%20", "%09"].iter().find_map(|e| {
        u.len().checked_sub(3).filter(|&i| u.is_char_boundary(i) && u[i..].eq_ignore_ascii_case(e)).map(|i| &u[..i])
    }) {
        u = rest;
    }
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask_body(pairs: Vec<(&str, plist::Value)>) -> Vec<u8> {
        let d: plist::Dictionary = pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        plist_bytes(d).unwrap()
    }

    fn strings(v: &[&str]) -> plist::Value {
        plist::Value::Array(v.iter().map(|s| plist::Value::String(s.to_string())).collect())
    }

    #[test]
    fn link_ask() {
        // Shape OpenDrop's client sends for `send --url`.
        let body = ask_body(vec![
            ("SenderComputerName", "Mac".into()),
            ("BundleID", "com.apple.finder".into()),
            ("Items", strings(&["https://example.com/a", "  https://b.org  "])),
        ]);
        let ask = parse_ask(&body).unwrap();
        assert_eq!((ask.from.as_str(), ask.files), ("Mac", 0));
        assert_eq!(ask.links, ["https://example.com/a", "https://b.org"]);
    }

    #[test]
    fn file_ask() {
        let file = plist::Value::Dictionary(plist_dict(&[("FileName", "a.jpg"), ("FileBomPath", "./a.jpg")]));
        let ask = parse_ask(&ask_body(vec![("Files", plist::Value::Array(vec![file]))])).unwrap();
        assert_eq!((ask.files, ask.links.len(), ask.from.as_str()), (1, 0, "?"));
    }

    #[test]
    fn untrusted_items() {
        let long = format!("https://x.com/{}", "a".repeat(MAX_LINK_LEN));
        let mut items = vec![plist::Value::Integer(1.into()), "".into(), long.into(), "https://a\nb".into(), "ok:1".into()];
        items.extend((0..100).map(|i| plist::Value::String(format!("https://e.com/{i}"))));
        let ask = parse_ask(&ask_body(vec![("Items", plist::Value::Array(items))])).unwrap();
        assert_eq!(ask.links.len(), MAX_LINKS);
        assert_eq!(ask.links[..2], ["ok:1", "https://e.com/0"]);
        assert!(parse_ask(&ask_body(vec![("Items", "https://e.com".into())])).unwrap().links.is_empty());
        assert_eq!(parse_ask(b"not a plist"), None);
        assert_eq!(parse_ask(&ask_body(vec![])).unwrap().keys.len(), 0);
    }

    /// (file name, content) per forwarded file, and the nearby sender passed with each forward.
    type Got = Arc<std::sync::Mutex<Vec<(String, String)>>>;
    type Froms = Arc<std::sync::Mutex<Vec<Option<String>>>>;

    /// A receiver whose phone accepts or declines; `nearby`: nearby devices may send.
    fn receiver(tag: &str, accept: bool, nearby: bool) -> (Receiver, Got, Froms) {
        let spool = std::env::temp_dir().join(format!("dropbridge-test-{}-{tag}", std::process::id()));
        let (got, froms): (Got, Froms) = (Arc::default(), Arc::default());
        let (g, fr) = (got.clone(), froms.clone());
        let forward: Forward = Arc::new(move |payload: Payload, from: Option<String>| {
            let g = g.clone();
            fr.lock().unwrap().push(from);
            Box::pin(async move {
                match payload {
                    Payload::Files(files) => {
                        for f in files {
                            g.lock().unwrap().push((f.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&f)?));
                        }
                    }
                    Payload::Links(links) => g.lock().unwrap().push(("links".into(), links.join("\n"))),
                }
                if !accept {
                    bail!("declined");
                }
                Ok(())
            })
        });
        let nearby = nearby.then(Nearby::default);
        (Receiver { name: "phone".into(), model: "Android".into(), spool, forward, nearby }, got, froms)
    }

    /// POSTs over an in-memory connection; returns the status line.
    async fn post(rx: &Receiver, remote: Option<IpAddr>, path: &str, headers: &str, body: &[u8]) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let head = format!("POST {path} HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        client.write_all(&[head.as_bytes(), body].concat()).await.unwrap();
        handle(server, rx, remote).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).lines().next().unwrap_or_default().to_string()
    }

    /// POSTs an Ask from this Mac; returns the status line and what was forwarded.
    async fn ask_over_http(body: Vec<u8>, accept: bool) -> (String, Vec<(String, String)>) {
        let (rx, got, _) = receiver(&format!("ask-{accept}"), accept, false);
        let status = post(&rx, None, "/Ask", "", &body).await;
        // The temp file and its directory are gone afterwards.
        assert!(std::fs::read_dir(&rx.spool).map_or(true, |mut d| d.next().is_none()));
        let _ = std::fs::remove_dir_all(&rx.spool);
        let got = got.lock().unwrap().clone();
        (status, got)
    }

    const NEARBY: Option<IpAddr> = Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 7)));

    fn nearby_file_ask(names: &[&str]) -> Vec<u8> {
        let files = names.iter().map(|n| plist::Value::Dictionary(plist_dict(&[("FileName", n)]))).collect();
        ask_body(vec![("SenderComputerName", "Sam's iPhone".into()), ("Files", plist::Value::Array(files))])
    }

    /// One stored cpio entry "a.txt" = "hi", as Finder uploads it.
    fn cpio_upload() -> Vec<u8> {
        let entry = |name: &str, mode: u32, data: &[u8]| {
            let mut e = format!("070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}", 0, 1, mode, 0, 0, 1, 0, 0, name.len() + 1, data.len()).into_bytes();
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            e.extend_from_slice(data);
            e
        };
        [entry("./a.txt", 0o100644, b"hi"), entry("TRAILER!!!", 0, b"")].concat()
    }

    #[tokio::test]
    async fn nearby_files_go_to_the_phone_which_decides() {
        let (upload, ctype) = (cpio_upload(), "Content-Type: application/x-cpio\r\n");
        let (rx, got, froms) = receiver("nearby-yes", true, true);
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &nearby_file_ask(&["a.txt"])).await, "HTTP/1.1 200 OK");
        assert_eq!(post(&rx, NEARBY, "/Upload", ctype, &upload).await, "HTTP/1.1 200 OK");
        assert_eq!(*got.lock().unwrap(), [("a.txt".to_string(), "hi".to_string())]);
        // The phone is told who really sent it; this Mac's own uploads carry no name.
        assert_eq!(post(&rx, None, "/Upload", ctype, &upload).await, "HTTP/1.1 200 OK");
        assert_eq!(*froms.lock().unwrap(), [Some("Sam's iPhone".to_string()), None]);
        let _ = std::fs::remove_dir_all(&rx.spool);
        // The phone declines: the sender sees it failed.
        let (rx, _, _) = receiver("nearby-declined", false, true);
        assert_eq!(post(&rx, NEARBY, "/Upload", ctype, &upload).await, "HTTP/1.1 500 Internal Server Error");
        let _ = std::fs::remove_dir_all(&rx.spool);
    }

    #[tokio::test]
    async fn nearby_off_refuses_other_devices() {
        let (rx, got, _) = receiver("nearby-off", true, false);
        let link = ask_body(vec![("Items", strings(&["https://example.com"]))]);
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &link).await, "HTTP/1.1 403 Forbidden");
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &nearby_file_ask(&["a.txt"])).await, "HTTP/1.1 403 Forbidden");
        assert_eq!(post(&rx, NEARBY, "/Upload", "Content-Type: application/x-cpio\r\n", &cpio_upload()).await, "HTTP/1.1 403 Forbidden");
        assert!(got.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn nearby_links_and_empty_asks() {
        let (rx, got, froms) = receiver("nearby-link", true, true);
        let link = ask_body(vec![("Items", strings(&["https://example.com"]))]);
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &link).await, "HTTP/1.1 200 OK");
        assert_eq!(got.lock().unwrap().len(), 1);
        assert_eq!(*froms.lock().unwrap(), [Some("A nearby device".to_string())]); // Ask without a name
        // An Ask with nothing to send is refused.
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &ask_body(vec![])).await, "HTTP/1.1 403 Forbidden");
        let _ = std::fs::remove_dir_all(&rx.spool);
    }

    #[tokio::test]
    async fn one_nearby_transfer_per_phone_at_a_time() {
        let (upload, ctype) = (cpio_upload(), "Content-Type: application/x-cpio\r\n");
        let (rx, got, _) = receiver("nearby-busy", true, true);
        let link = ask_body(vec![("Items", strings(&["https://example.com"]))]);
        let held = rx.nearby.as_ref().unwrap().claim().expect("free at first");
        assert!(rx.nearby.as_ref().unwrap().claim().is_none());
        // While one nearby transfer runs, other nearby ones are refused; this Mac's are not.
        assert_eq!(post(&rx, NEARBY, "/Upload", ctype, &upload).await, "HTTP/1.1 403 Forbidden");
        assert_eq!(post(&rx, NEARBY, "/Ask", "", &link).await, "HTTP/1.1 403 Forbidden");
        assert_eq!(post(&rx, None, "/Upload", ctype, &upload).await, "HTTP/1.1 200 OK");
        drop(held);
        assert_eq!(post(&rx, NEARBY, "/Upload", ctype, &upload).await, "HTTP/1.1 200 OK");
        assert_eq!(got.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&rx.spool);
    }

    #[tokio::test]
    async fn link_is_forwarded_before_the_answer() {
        let body = ask_body(vec![("Items", strings(&["https://www.example.com/a", "https://b.org"]))]);
        let (status, got) = ask_over_http(body.clone(), true).await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(got, [("links".to_string(), "https://www.example.com/a\nhttps://b.org".to_string())]);
        let (status, got) = ask_over_http(body, false).await;
        assert!(status.starts_with("HTTP/1.1 500"), "{status}");
        assert_eq!(got.len(), 1);
    }

    #[tokio::test]
    async fn file_ask_is_answered_without_forwarding() {
        let file = plist::Value::Dictionary(plist_dict(&[("FileName", "a.jpg")]));
        let body = ask_body(vec![("Files", plist::Value::Array(vec![file])), ("Items", strings(&["https://x.com"]))]);
        let (status, got) = ask_over_http(body, false).await;
        assert_eq!((status.as_str(), got.len()), ("HTTP/1.1 200 OK", 0));
    }

    #[test]
    fn sender_names() {
        assert_eq!(sender_name("Sam's iPhone"), "Sam's iPhone");
        assert_eq!(sender_name(" Sam\n's\u{7} iPhone "), "Sam's iPhone");
        assert_eq!(sender_name("?"), "A nearby device");
        assert_eq!(sender_name("StarrLord ✨"), "StarrLord ✨");
        // Cut on a character boundary to at most MAX_SENDER_BYTES, ellipsis included.
        assert_eq!(sender_name("Samantha's iPhone 15 Pro Max"), "Samantha's iPhone 1…");
        assert_eq!(sender_name(&"é".repeat(50)), format!("{}…", "é".repeat(9)));
        for n in ["Samantha's iPhone 15 Pro Max", &"é".repeat(50), &"✨".repeat(30)] {
            assert!(sender_name(n).len() <= MAX_SENDER_BYTES, "{n}");
        }
    }

    #[test]
    fn trims_encoded_space_at_the_end() {
        assert_eq!(trim_encoded_space("https://docs.sidestore.io/x%0A"), "https://docs.sidestore.io/x");
        assert_eq!(trim_encoded_space("https://a.io/x%0d%0A%20"), "https://a.io/x");
        assert_eq!(trim_encoded_space("https://a.io/%0Ax"), "https://a.io/%0Ax");
        assert_eq!(trim_encoded_space("%0A"), "");
        assert_eq!(trim_encoded_space("é%0"), "é%0");
    }
}
