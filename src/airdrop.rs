//! A fake AirDrop receiver: Finder sees it as a nearby device and sends files to it.
//!
//! Protocol (as spoken by macOS 26 sharingd): HTTPS on AWDL, chunked request bodies,
//! `POST /Discover` -> name, `POST /Ask` -> accept, `POST /Upload` -> dvzip/cpio stream.
//! A link comes as an `/Ask` with `Items` (URL strings) and no `Files`, and no `/Upload` follows.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::archive::{self, CpioExtractor};

/// Called with the received files; resolves when the real device accepted them.
pub type Forward =
    Arc<dyn Fn(Vec<PathBuf>) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

pub struct Receiver {
    /// Shown under the icon in Finder.
    pub name: String,
    pub model: String,
    pub spool: PathBuf,
    pub forward: Forward,
}

/// Lets a listener accept connections arriving over AWDL (SO_RECV_ANYIF).
const SO_RECV_ANYIF: libc::c_int = 0x1104;

pub fn bind() -> Result<TcpListener> {
    let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    s.set_only_v6(true)?;
    let on: libc::c_int = 1;
    // SAFETY: setsockopt with a valid fd and an int-sized option value.
    let rc = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&s),
            libc::SOL_SOCKET,
            SO_RECV_ANYIF,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("SO_RECV_ANYIF");
    }
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    s.listen(16)?;
    s.set_nonblocking(true)?;
    Ok(TcpListener::from_std(s.into())?)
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
        // Serve only this Mac's Finder. AWDL reaches nearby Macs too, and their files would pass
        // through this Mac; refusing them also keeps the phone out of their AirDrop list.
        let own = from.ip().is_loopback() || matches!(from.ip(), IpAddr::V6(ip) if Some(ip) == crate::bonjour::awdl_address());
        if !own {
            log::debug!("ignoring AirDrop connection from another Mac at {from}");
            continue;
        }
        let (tls, rx) = (tls.clone(), rx.clone());
        tokio::spawn(async move {
            match tls.accept(tcp).await {
                Ok(stream) => {
                    if let Err(e) = handle(stream, &rx).await {
                        log::warn!("AirDrop connection from {from}: {e:#}");
                    }
                }
                Err(e) => log::debug!("TLS handshake from {from}: {e}"),
            }
        });
    }
}

struct Request {
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

async fn handle<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(stream: S, rx: &Receiver) -> Result<()> {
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
                let ask = parse_ask(&body.read_all(&mut conn).await?).unwrap_or_default();
                log_ask(&ask, &rx.name);
                let reply = plist_bytes(plist_dict(&[("ReceiverComputerName", &rx.name), ("ReceiverModelName", &rx.model)]))?;
                // Links get no /Upload, so they are forwarded now and the phone's answer is the Ask's.
                if ask.files > 0 || ask.links.is_empty() {
                    (200, reply)
                } else if let Err(e) = send_links(&ask.links, rx).await {
                    log::warn!("link to {} failed: {e:#}", rx.name);
                    (500, Vec::new()) // the body was read, so the connection stays usable
                } else {
                    (200, reply)
                }
            }
            "/Upload" => match upload(&req, &mut body, &mut conn, rx).await {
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
) -> Result<()> {
    let ctype = req.header("Content-Type").unwrap_or_default().to_ascii_lowercase();
    let id = req.header("TransferID").unwrap_or("upload").replace(['/', '.'], "_");
    let dir = rx.spool.join(id);
    let result = async {
        tokio::fs::create_dir_all(&dir).await?;
        let files = receive(&ctype, body, conn, &dir).await?;
        log::info!("received {} file(s) for {}, forwarding", files.len(), rx.name);
        (rx.forward)(files).await
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

/// Spool subdirectories for links; unique so concurrent asks don't share one.
static LINK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Sends links as a small text file: rqs_lib can only send files, not Quick Share text.
async fn send_links(links: &[String], rx: &Receiver) -> Result<()> {
    let dir = rx.spool.join(format!("links-{}", LINK_SEQ.fetch_add(1, Ordering::Relaxed)));
    let result = async {
        tokio::fs::create_dir_all(&dir).await?;
        let file = dir.join(link_file_name(links));
        tokio::fs::write(&file, links.join("\n") + "\n").await?;
        log::info!("forwarding {} link(s) to {} as {:?}", links.len(), rx.name, file.file_name().unwrap_or_default());
        (rx.forward)(vec![file]).await
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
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
            loop {
                let n = body.read(conn, &mut buf).await?;
                if n == 0 {
                    break;
                }
                cpio.feed(&buf[..n])?;
            }
        }
        other => bail!("unsupported upload type {other:?}"),
    }
    cpio.finish()
}

async fn read_head<R: AsyncBufRead + Unpin>(conn: &mut R) -> Result<Option<Request>> {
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
enum Body {
    Chunked { left: u64, done: bool },
    Length(u64),
}

const MAX_SMALL_BODY: usize = 16 << 20;

impl Body {
    fn new(req: &Request) -> Result<Self> {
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

    async fn read_all<R: AsyncBufRead + Unpin>(&mut self, conn: &mut R) -> Result<Vec<u8>> {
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

fn parse_ask(body: &[u8]) -> Option<Ask> {
    let plist::Value::Dictionary(d) = plist::from_bytes::<plist::Value>(body).ok()? else { return None };
    let links = d.get("Items").and_then(|v| v.as_array()).into_iter().flatten();
    // Drop rather than truncate: a cut URL is wrong. Control chars would break one-per-line.
    let links = links
        .filter_map(|v| v.as_string())
        .map(str::trim)
        .filter(|u| !u.is_empty() && u.len() <= MAX_LINK_LEN && !u.chars().any(char::is_control));
    Some(Ask {
        from: d.get("SenderComputerName").and_then(|v| v.as_string()).unwrap_or("?").to_string(),
        files: d.get("Files").and_then(|v| v.as_array()).map_or(0, Vec::len),
        links: links.take(MAX_LINKS).map(str::to_string).collect(),
        keys: d.keys().take(20).cloned().collect(),
    })
}

fn log_ask(ask: &Ask, to: &str) {
    let Ask { from, files, links, keys } = ask;
    match (files, links.len()) {
        (0, 0) => log::info!("{from} sent {to} an ask with nothing to forward (keys: {})", keys.join(", ")),
        (0, n) => log::info!("{from} wants to send {n} link(s) to {to}"),
        (f, 0) => log::info!("{from} wants to send {f} file(s) to {to}"),
        (f, n) => log::warn!("{from} wants to send {f} file(s) and {n} link(s) to {to}; only the files are forwarded"),
    }
}

/// Name on the phone, e.g. "Link - example.com.txt". A .txt opens everywhere on Android
/// (viewers usually make URLs tappable); .webloc/.url don't open there and .html would run content.
fn link_file_name(links: &[String]) -> String {
    let host = links.first().and_then(|u| link_host(u)).unwrap_or_default().to_lowercase();
    let host: String = host.chars().filter(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_')).take(50).collect();
    let host = host.trim_matches('.');
    let kind = if links.len() > 1 { "Links" } else { "Link" };
    if host.is_empty() { format!("{kind}.txt") } else { format!("{kind} - {host}.txt") }
}

/// "https://user@www.example.com:8080/x" -> "example.com"; None without "scheme://".
fn link_host(url: &str) -> Option<&str> {
    let authority = url.split_once("://")?.1.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    Some(host.strip_prefix("www.").unwrap_or(host))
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

    /// POSTs an Ask over an in-memory connection; returns the status line and what was forwarded.
    async fn ask_over_http(body: Vec<u8>, accept: bool) -> (String, Vec<(String, String)>) {
        let spool = std::env::temp_dir().join(format!("dropbridge-test-{}-{accept}", std::process::id()));
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g = got.clone();
        let forward: Forward = Arc::new(move |files: Vec<PathBuf>| {
            let g = g.clone();
            Box::pin(async move {
                for f in files {
                    g.lock().unwrap().push((f.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&f)?));
                }
                if !accept {
                    bail!("declined");
                }
                Ok(())
            })
        });
        let rx = Receiver { name: "phone".into(), model: "Android".into(), spool: spool.clone(), forward };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let head = format!("POST /Ask HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        client.write_all(&[head.as_bytes(), &body].concat()).await.unwrap();
        handle(server, &rx).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        // The temp file and its directory are gone afterwards.
        assert!(std::fs::read_dir(&spool).map_or(true, |mut d| d.next().is_none()));
        let _ = std::fs::remove_dir_all(&spool);
        let got = got.lock().unwrap().clone();
        (String::from_utf8_lossy(&resp).lines().next().unwrap_or_default().to_string(), got)
    }

    #[tokio::test]
    async fn link_is_forwarded_before_the_answer() {
        let body = ask_body(vec![("Items", strings(&["https://www.example.com/a", "https://b.org"]))]);
        let (status, got) = ask_over_http(body.clone(), true).await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(got, [("Links - example.com.txt".to_string(), "https://www.example.com/a\nhttps://b.org\n".to_string())]);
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
    fn file_names() {
        let name = |v: &[&str]| link_file_name(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(name(&["https://www.Example.com/path/x?q=1#f"]), "Link - example.com.txt");
        assert_eq!(name(&["https://u:p@news.site.org:8443"]), "Link - news.site.org.txt");
        assert_eq!(name(&["https://a.io", "https://b.io"]), "Links - a.io.txt");
        assert_eq!(name(&["mailto:me@x.com"]), "Link.txt");
        assert_eq!(name(&["https://.."]), "Link.txt");
        assert_eq!(name(&["https://ex\u{7}am\u{202e}ple.com\\x"]), "Link - example.comx.txt");
        assert_eq!(name(&["https://bücher.de"]), "Link - bücher.de.txt");
        assert_eq!(name(&[&format!("https://{}.com", "a".repeat(200))]), format!("Link - {}.txt", "a".repeat(50)));
    }
}
