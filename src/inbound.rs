//! Android -> Mac: ask before accepting a Quick Share transfer, then save, copy or open it.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rqs_lib::channel::{ChannelAction, ChannelDirection, ChannelMessage, TransferType};
use rqs_lib::{DeviceType, State};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc};

use crate::notify;

/// Longest text shown in the consent dialog.
const DIALOG_CHARS: usize = 300;
/// Longest text shown in a notification.
const PREVIEW_CHARS: usize = 100;
/// File names listed in the dialog before "and N more".
const DIALOG_FILES: usize = 10;

/// What the phone offers, as far as it is known when asking. rqs_lib only says whether text is a
/// link, text or Wi-Fi once it has arrived; before that there is just its title (the sender's
/// preview of the text or link, or the Wi-Fi network name).
#[derive(Debug, PartialEq)]
enum Offer<'a> {
    Files(&'a [String]),
    Link(&'a str),
    Text(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Choice {
    Decline,
    Accept,
    /// Accept, then reveal the files in Finder or open the link.
    Show,
}

/// What arrived, once the transfer finished.
#[derive(Debug, PartialEq)]
enum Received {
    Files,
    Link(String),
    Text(String),
    Wifi { ssid: String, password: String },
}

/// A transfer between consent and finish.
#[derive(Default)]
struct Pending {
    show: bool,
    /// Where rqs_lib writes each file.
    saved: Vec<PathBuf>,
}

/// Ask Accept/Decline for each inbound transfer; once finished, notify and copy, open or reveal it.
pub async fn run(msgs: broadcast::Sender<ChannelMessage>, auto_accept: bool, learn: mpsc::Sender<(Ipv4Addr, String)>) {
    let mut rx = msgs.subscribe();
    let pending: Arc<Mutex<HashMap<String, Pending>>> = Arc::default();
    loop {
        let m = match rx.recv().await {
            Ok(m) => m,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => return,
        };
        if m.direction != ChannelDirection::LibToFront || m.rtype != Some(TransferType::Inbound) {
            continue;
        }
        let meta = m.meta.clone().unwrap_or_default();
        let from = meta.source.as_ref().map_or("A device".to_string(), |s| s.name.clone());
        // Inbound ids are the sender's "ip:port"; a sender always includes its name.
        // Computers are skipped: they never show in AirDrop, and their name would stick to the IP.
        if let (Some(src), Some(Ok(ip))) = (&meta.source, m.id.split(':').next().map(str::parse)) {
            if src.device_type != DeviceType::Laptop {
                let _ = learn.try_send((ip, src.name.clone()));
            }
        }
        match m.state {
            Some(State::WaitingForUserConsent) if !pending.lock().unwrap().contains_key(&m.id) => {
                let files = meta.files.unwrap_or_default();
                // rqs_lib joins the phone's file name onto the download folder as is, so "../x" or
                // "/x" would be written outside it.
                if let Some(bad) = files.iter().find(|n| !safe_name(n)) {
                    log::warn!("declined files from {from}: unsafe file name {bad:?}");
                    pending.lock().unwrap().insert(m.id.clone(), Pending::default());
                    reply(&msgs, m.id, false);
                    tokio::spawn(async move { notify("Quick Share", &format!("Declined files from {from}: unsafe file name")).await });
                    continue;
                }
                // Same rule as rqs_lib, which picked the names just before sending this message.
                let saved = meta.destination.map(|d| files.iter().map(|n| saved_path(Path::new(&d), n)).collect()).unwrap_or_default();
                pending.lock().unwrap().insert(m.id.clone(), Pending { show: false, saved });
                let (msgs, pending) = (msgs.clone(), pending.clone());
                let (title, pin) = (meta.text_description.unwrap_or_default(), meta.pin_code.unwrap_or_default());
                tokio::spawn(async move {
                    let offer = offer(&files, &title);
                    let choice = if auto_accept {
                        Choice::Accept // never opens anything unasked
                    } else {
                        let (buttons, default) = buttons(&offer);
                        choice(&ask(&dialog_text(&from, &offer, &pin), buttons, default).await)
                    };
                    if let Some(p) = pending.lock().unwrap().get_mut(&m.id) {
                        p.show = choice == Choice::Show;
                    }
                    reply(&msgs, m.id, choice != Choice::Decline);
                });
            }
            Some(State::Finished) => {
                let p = pending.lock().unwrap().remove(&m.id).unwrap_or_default();
                // TextPayloadType is not exported by rqs_lib; its Debug name is "Url", "Text" or "Wifi".
                let kind = meta.text_type.as_ref().map(|t| format!("{t:?}"));
                let got = received(kind.as_deref(), meta.text_payload.as_deref().unwrap_or(""), meta.text_description.as_deref().unwrap_or(""));
                let names = match p.saved.iter().map(|f| f.file_name().map(|n| n.to_string_lossy().into_owned())).collect::<Option<Vec<_>>>() {
                    Some(n) if !n.is_empty() => n,
                    _ => meta.files.unwrap_or_default(),
                };
                tokio::spawn(finished(from, got, p, names, meta.destination));
            }
            Some(State::Rejected | State::Cancelled | State::Disconnected) => {
                pending.lock().unwrap().remove(&m.id);
            }
            _ => {}
        }
    }
}

fn reply(msgs: &broadcast::Sender<ChannelMessage>, id: String, accept: bool) {
    let action = if accept { ChannelAction::AcceptTransfer } else { ChannelAction::RejectTransfer };
    let _ = msgs.send(ChannelMessage { id, direction: ChannelDirection::FrontToLib, action: Some(action), ..Default::default() });
}

async fn finished(from: String, got: Received, p: Pending, names: Vec<String>, dir: Option<String>) {
    let copied = |ok: bool, what: &str| if ok { format!("{what} from {from} copied") } else { format!("{what} from {from}") };
    match got {
        Received::Files => {
            notify("Quick Share", &file_summary(&names, &from)).await;
            if p.show {
                // The first file that exists; else the folder (e.g. a file was moved meanwhile).
                match (p.saved.iter().find(|f| f.exists()), dir) {
                    (Some(f), _) => exec("/usr/bin/open", &["-R".as_ref(), f.as_os_str()]).await,
                    (None, Some(d)) => exec("/usr/bin/open", &[d.as_ref()]).await,
                    _ => {}
                }
            }
        }
        Received::Link(url) => {
            notify(&copied(pbcopy(&url).await, "Link"), &truncate(&url, PREVIEW_CHARS)).await;
            // Only web links: other schemes could start any app on this Mac.
            if p.show && is_web_url(&url) {
                exec("/usr/bin/open", &[url.as_ref()]).await;
            }
        }
        Received::Text(text) => notify(&copied(pbcopy(&text).await, "Text"), &preview(&text)).await,
        Received::Wifi { ssid, password } if password.is_empty() => {
            notify(&format!("Wi-Fi network from {from}"), &format!("{ssid} (no password)")).await
        }
        Received::Wifi { ssid, password } => notify(&copied(pbcopy(&password).await, "Wi-Fi password"), &format!("Network: {ssid}")).await,
    }
}

async fn exec(cmd: &str, args: &[&std::ffi::OsStr]) {
    if let Err(e) = Command::new(cmd).args(args).status().await {
        log::warn!("{cmd}: {e}");
    }
}

/// Put `text` on the clipboard.
async fn pbcopy(text: &str) -> bool {
    // Under launchd LANG is unset and pbcopy would garble non-ASCII text.
    let child = Command::new("/usr/bin/pbcopy").env("LANG", "en_US.UTF-8").stdin(std::process::Stdio::piped()).spawn();
    let Ok(mut child) = child else { return false };
    let wrote = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(text.as_bytes()).await.is_ok(), // dropping stdin ends the input
        None => false,
    };
    wrote && child.wait().await.is_ok_and(|s| s.success())
}

/// Dialog with `buttons`; returns the one clicked, or "" if it timed out or failed. Text and
/// buttons are passed as arguments so they need no escaping.
async fn ask(text: &str, buttons: &[&str], default: &str) -> String {
    let out = Command::new("/usr/bin/osascript")
        .args([
            "-e", "on run argv",
            "-e", r#"set r to display dialog (item 1 of argv) with title "Quick Share" buttons (items 3 thru -1 of argv) default button (item 2 of argv) giving up after 60"#,
            "-e", "return button returned of r",
            "-e", "end run",
            text, default,
        ])
        .args(buttons)
        .output()
        .await;
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

fn offer<'a>(files: &'a [String], title: &'a str) -> Offer<'a> {
    if !files.is_empty() {
        Offer::Files(files)
    } else if looks_like_link(title) {
        Offer::Link(title)
    } else {
        Offer::Text(title)
    }
}

/// Buttons and the default one. Opening a link is never the default.
fn buttons(o: &Offer) -> (&'static [&'static str], &'static str) {
    match o {
        Offer::Files(_) => (&["Decline", "Accept", "Accept & Show"], "Accept"),
        Offer::Link(_) => (&["Decline", "Copy", "Open"], "Copy"),
        Offer::Text(_) => (&["Decline", "Copy"], "Copy"),
    }
}

fn choice(button: &str) -> Choice {
    match button {
        "Accept" | "Copy" => Choice::Accept,
        "Accept & Show" | "Open" => Choice::Show,
        _ => Choice::Decline, // "Decline", or gave up after 60 seconds
    }
}

fn dialog_text(from: &str, o: &Offer, pin: &str) -> String {
    let what = match o {
        Offer::Files(files) => {
            let mut list = files.iter().take(DIALOG_FILES).map(|f| truncate(f, 80)).collect::<Vec<_>>();
            if files.len() > DIALOG_FILES {
                list.push(format!("and {} more", files.len() - DIALOG_FILES));
            }
            format!("{from} wants to send you:\n\n{}", list.join("\n"))
        }
        Offer::Link(l) => format!("{from} wants to send you a link:\n\n{}", truncate(l, DIALOG_CHARS)),
        Offer::Text("") => format!("{from} wants to send you text."),
        Offer::Text(t) => format!("{from} wants to send you:\n\n{}", truncate(t, DIALOG_CHARS)),
    };
    if pin.is_empty() {
        what
    } else {
        format!("{what}\n\nPIN: {pin}")
    }
}

fn received(kind: Option<&str>, payload: &str, title: &str) -> Received {
    let text = payload.trim();
    match kind {
        Some("Url") => Received::Link(text.to_string()),
        // Some apps share a link as plain text.
        Some("Text") if is_web_url(text) => Received::Link(text.to_string()),
        Some("Text") => Received::Text(payload.to_string()),
        Some("Wifi") => Received::Wifi { ssid: title.to_string(), password: wifi_password(payload, title) },
        _ => Received::Files,
    }
}

/// rqs_lib reports Wi-Fi as "<ssid>: <password>", the password being the raw WifiCredentials
/// protobuf cut before the hidden_ssid field and trimmed. Trimming removes the field tag
/// ('\n') but keeps the length byte in front of the password unless it was whitespace too.
fn wifi_password(payload: &str, ssid: &str) -> String {
    let raw = payload.strip_prefix(&format!("{ssid}: ")).or_else(|| payload.split_once(": ").map(|(_, p)| p)).unwrap_or(payload);
    match raw.as_bytes().first() {
        Some(&n) if n < 0x80 && n as usize + 1 == raw.len() => raw[1..].to_string(),
        _ => raw.to_string(),
    }
}

/// An http(s) URL that is safe to hand to `open`.
fn is_web_url(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    let rest = l.strip_prefix("https://").or_else(|| l.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/')) && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A URL, or a bare host like "example.com" (what Android usually sends as a link's title).
fn looks_like_link(t: &str) -> bool {
    if is_web_url(t) {
        return true;
    }
    let labels: Vec<&str> = t.split('/').next().unwrap_or("").split('.').collect();
    !t.contains(char::is_whitespace)
        && labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels.last().is_some_and(|l| l.len() >= 2 && l.chars().all(|c| c.is_ascii_alphabetic()))
}

/// "photo.jpg from Pixel 8", "photo.jpg and 2 more from Pixel 8".
fn file_summary(names: &[String], from: &str) -> String {
    match names {
        [] => format!("Files from {from}"),
        [one] => format!("{one} from {from}"),
        [first, rest @ ..] => format!("{first} and {} more from {from}", rest.len()),
    }
}

/// Short one-line version of `text` for a notification.
fn preview(text: &str) -> String {
    truncate(&text.split_whitespace().collect::<Vec<_>>().join(" "), PREVIEW_CHARS)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    format!("{}…", s.chars().take(max - 1).collect::<String>().trim_end())
}

/// rqs_lib joins the name onto the download folder unchecked. Control characters (newlines)
/// could also fake lines such as the PIN in the consent dialog.
fn safe_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains('/') && !n.chars().any(char::is_control)
}

/// Where rqs_lib saves `name`: "name", or "1_name", "2_name", ... if taken.
fn saved_path(dir: &Path, name: &str) -> PathBuf {
    let mut p = dir.join(name);
    let mut n = 1;
    while p.exists() {
        p = dir.join(format!("{n}_{name}"));
        n += 1;
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn summary() {
        assert_eq!(file_summary(&s(&["photo.jpg"]), "Pixel 8"), "photo.jpg from Pixel 8");
        assert_eq!(file_summary(&s(&["photo.jpg", "a", "b"]), "Pixel 8"), "photo.jpg and 2 more from Pixel 8");
        assert_eq!(file_summary(&[], "Pixel 8"), "Files from Pixel 8");
    }

    #[test]
    fn web_urls() {
        assert!(is_web_url("https://example.com/a?b=c"));
        assert!(is_web_url("HTTP://example.com"));
        for bad in ["file:///etc/passwd", "javascript:alert(1)", "ssh://x", "https://", "http:///x", "https://a b", "https://a\nb", "example.com", "x-apple.systempreferences:"] {
            assert!(!is_web_url(bad), "{bad}");
        }
    }

    #[test]
    fn links() {
        assert!(looks_like_link("https://example.com/x"));
        assert!(looks_like_link("www.youtube.com"));
        assert!(looks_like_link("example.com/watch"));
        for not in ["", "hello world", "Thanks.", "MyHomeWiFi", "1.5", "see example.com", "a..com"] {
            assert!(!looks_like_link(not), "{not}");
        }
    }

    #[test]
    fn truncating() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("0123456789", 10), "0123456789");
        assert_eq!(truncate("01234 6789abc", 7), "01234…");
        assert_eq!(truncate("ééééé", 3), "éé…");
        assert_eq!(preview("line one\n\n  line two"), "line one line two");
    }

    #[test]
    fn dialogs() {
        let files = s(&["photo.jpg", "b.pdf"]);
        let o = offer(&files, "");
        assert_eq!(dialog_text("Pixel 8", &o, "1234"), "Pixel 8 wants to send you:\n\nphoto.jpg\nb.pdf\n\nPIN: 1234");
        assert_eq!(buttons(&o).1, "Accept");
        let o = offer(&[], "example.com");
        assert_eq!(o, Offer::Link("example.com"));
        assert_eq!(dialog_text("Pixel 8", &o, ""), "Pixel 8 wants to send you a link:\n\nexample.com");
        assert_eq!(buttons(&o), (&["Decline", "Copy", "Open"][..], "Copy"));
        assert_eq!(dialog_text("Pixel 8", &offer(&[], ""), ""), "Pixel 8 wants to send you text.");
        let long = "x ".repeat(500);
        assert!(dialog_text("P", &offer(&[], &long), "").chars().count() < DIALOG_CHARS + 30);
        let many: Vec<String> = (0..15).map(|i| format!("f{i}")).collect();
        assert!(dialog_text("P", &offer(&many, ""), "").ends_with("f9\nand 5 more"));
    }

    #[test]
    fn choices() {
        assert_eq!(choice("Accept & Show"), Choice::Show);
        assert_eq!(choice("Open"), Choice::Show);
        assert_eq!(choice("Copy"), Choice::Accept);
        assert_eq!(choice("Accept"), Choice::Accept);
        assert_eq!(choice(""), Choice::Decline);
        assert_eq!(choice("Decline"), Choice::Decline);
    }

    #[test]
    fn received_kinds() {
        assert_eq!(received(Some("Url"), "https://x.com \n", "x.com"), Received::Link("https://x.com".into()));
        assert_eq!(received(Some("Text"), "https://x.com", ""), Received::Link("https://x.com".into()));
        assert_eq!(received(Some("Text"), "hi there", "hi"), Received::Text("hi there".into()));
        assert_eq!(received(None, "", ""), Received::Files);
        assert_eq!(received(Some("Wifi"), "Home: \x08password", "Home"), Received::Wifi { ssid: "Home".into(), password: "password".into() });
    }

    #[test]
    fn wifi() {
        // Length byte kept: 8 is not whitespace.
        assert_eq!(wifi_password("Home: \x08password", "Home"), "password");
        // Length 33 is '!', printable.
        let pw = "a".repeat(33);
        assert_eq!(wifi_password(&format!("Home: !{pw}"), "Home"), pw);
        // Length 12 is form feed, removed by rqs_lib's trim.
        assert_eq!(wifi_password("Home: password1234", "Home"), "password1234");
        assert_eq!(wifi_password("My: Net: \x03abc", "My: Net"), "abc");
        assert_eq!(wifi_password("Open: ", "Open"), "");
    }

    #[test]
    fn names() {
        assert!(safe_name("photo.jpg"));
        assert!(safe_name("..hidden"));
        for bad in ["", ".", "..", "../x", "/etc/x", "a/b", "a\0b", "x.jpg\n\nPIN: 1234"] {
            assert!(!safe_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn saved_paths() {
        let d = std::env::temp_dir().join(format!("dropbridge-inbound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(saved_path(&d, "a.txt"), d.join("a.txt"));
        std::fs::write(d.join("a.txt"), "").unwrap();
        std::fs::write(d.join("1_a.txt"), "").unwrap();
        assert_eq!(saved_path(&d, "a.txt"), d.join("2_a.txt"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
