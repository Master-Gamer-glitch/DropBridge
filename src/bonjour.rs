//! Advertise `_airdrop._tcp` services on AWDL through mDNSResponder (dns_sd), and browse
//! for other devices' services there (`browse`).
//!
//! Each peer gets its own hostname (an AAAA record pointing at this Mac's awdl0 address):
//! sharingd ignores a peer announced under this Mac's own hostname.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_void, CStr, CString};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::raw::c_char;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::sync::mpsc;

type DNSServiceRef = *mut c_void;
type DNSRecordRef = *mut c_void;
type RegisterRecordReply =
    extern "C" fn(DNSServiceRef, DNSRecordRef, u32, i32, *mut c_void);

type BrowseReply = extern "C" fn(DNSServiceRef, u32, u32, i32, *const c_char, *const c_char, *const c_char, *mut c_void);
type ResolveReply =
    extern "C" fn(DNSServiceRef, u32, u32, i32, *const c_char, *const c_char, u16, u16, *const u8, *mut c_void);
type AddrInfoReply = extern "C" fn(DNSServiceRef, u32, u32, i32, *const c_char, *const libc::sockaddr, u32, *mut c_void);

const FLAGS_ADD: u32 = 0x2;
const FLAGS_SHARE_CONNECTION: u32 = 0x4000;
const FLAGS_UNIQUE: u32 = 0x20;
/// Without it, browsing and resolving never look at AWDL, where iPhones announce AirDrop.
const FLAGS_INCLUDE_AWDL: u32 = 0x10_0000;
const PROTOCOL_IPV6: u32 = 0x2;
const RR_TYPE_AAAA: u16 = 28;
const RR_CLASS_IN: u16 = 1;

extern "C" {
    fn DNSServiceCreateConnection(sd: *mut DNSServiceRef) -> i32;
    fn DNSServiceRegisterRecord(
        sd: DNSServiceRef,
        rec: *mut DNSRecordRef,
        flags: u32,
        iface: u32,
        fullname: *const c_char,
        rrtype: u16,
        rrclass: u16,
        rdlen: u16,
        rdata: *const c_void,
        ttl: u32,
        cb: RegisterRecordReply,
        ctx: *mut c_void,
    ) -> i32;
    fn DNSServiceUpdateRecord(
        sd: DNSServiceRef,
        rec: DNSRecordRef,
        flags: u32,
        rdlen: u16,
        rdata: *const c_void,
        ttl: u32,
    ) -> i32;
    fn DNSServiceRegister(
        sd: *mut DNSServiceRef,
        flags: u32,
        iface: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port_be: u16,
        txtlen: u16,
        txt: *const c_void,
        cb: *const c_void,
        ctx: *mut c_void,
    ) -> i32;
    fn DNSServiceBrowse(
        sd: *mut DNSServiceRef,
        flags: u32,
        iface: u32,
        regtype: *const c_char,
        domain: *const c_char,
        cb: BrowseReply,
        ctx: *mut c_void,
    ) -> i32;
    fn DNSServiceResolve(
        sd: *mut DNSServiceRef,
        flags: u32,
        iface: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        cb: ResolveReply,
        ctx: *mut c_void,
    ) -> i32;
    fn DNSServiceGetAddrInfo(
        sd: *mut DNSServiceRef,
        flags: u32,
        iface: u32,
        protocol: u32,
        host: *const c_char,
        cb: AddrInfoReply,
        ctx: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(sd: DNSServiceRef) -> i32;
    fn DNSServiceProcessResult(sd: DNSServiceRef) -> i32;
    fn DNSServiceRefDeallocate(sd: DNSServiceRef);
}

extern "C" fn on_record(_: DNSServiceRef, _: DNSRecordRef, _: u32, err: i32, _: *mut c_void) {
    if err != 0 {
        log::warn!("mDNS host record registration failed: {err}");
    }
}

/// A registered AirDrop service. Unregisters (with mDNS goodbyes) on drop.
pub struct Advertisement {
    stop: Arc<AtomicBool>,
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Register `instance._airdrop._tcp` on AWDL, served by `host.local.` at `port`.
pub fn advertise(instance: &str, host: &str, port: u16, flags: u32) -> Result<Advertisement> {
    let addr = awdl_address().ok_or_else(|| anyhow::anyhow!("awdl0 has no IPv6 address"))?;
    let instance = CString::new(instance)?;
    let fullhost = CString::new(format!("{host}.local."))?;
    let regtype = CString::new("_airdrop._tcp")?;
    let txt_entry = format!("flags={flags}");
    let mut txt = vec![txt_entry.len() as u8];
    txt.extend_from_slice(txt_entry.as_bytes());

    // Explicit awdl0 index (not kDNSServiceInterfaceIndexP2P): answers then carry the
    // interface scope that a link-local address needs.
    // SAFETY: if_nametoindex takes a NUL-terminated name.
    let iface = unsafe { libc::if_nametoindex(c"awdl0".as_ptr()) };
    if iface == 0 {
        bail!("no awdl0 interface");
    }
    let mut conn: DNSServiceRef = ptr::null_mut();
    let mut record: DNSRecordRef = ptr::null_mut();
    let mut service: DNSServiceRef;
    // SAFETY: plain dns_sd calls; every pointer outlives the call, and `conn` (which owns
    // the record and service) is only touched by the thread below after this point.
    unsafe {
        check(DNSServiceCreateConnection(&mut conn), "DNSServiceCreateConnection")?;
        let octets = addr.octets();
        let err = DNSServiceRegisterRecord(
            conn, &mut record, FLAGS_UNIQUE, iface, fullhost.as_ptr(),
            RR_TYPE_AAAA, RR_CLASS_IN, 16, octets.as_ptr().cast(), 120, on_record, ptr::null_mut(),
        );
        if err != 0 {
            DNSServiceRefDeallocate(conn);
            bail!("DNSServiceRegisterRecord failed: {err}");
        }
        service = conn;
        let err = DNSServiceRegister(
            &mut service, FLAGS_SHARE_CONNECTION, iface, instance.as_ptr(), regtype.as_ptr(),
            ptr::null(), fullhost.as_ptr(), port.to_be(), txt.len() as u16, txt.as_ptr().cast(),
            ptr::null(), ptr::null_mut(),
        );
        if err != 0 {
            DNSServiceRefDeallocate(conn);
            bail!("DNSServiceRegister failed: {err}");
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let (conn, record) = (conn as usize, record as usize); // raw pointers aren't Send
    thread::spawn(move || {
        let (conn, record) = (conn as DNSServiceRef, record as DNSRecordRef);
        let mut current = addr;
        // SAFETY: this thread is now the only user of `conn` and `record`.
        unsafe {
            let mut pfd = libc::pollfd { fd: DNSServiceRefSockFD(conn), events: libc::POLLIN, revents: 0 };
            let mut ticks = 0u32;
            while !stop_thread.load(Ordering::Relaxed) {
                if libc::poll(&mut pfd, 1, 250) > 0 && DNSServiceProcessResult(conn) != 0 {
                    log::warn!("mDNSResponder connection lost");
                    break;
                }
                ticks += 1;
                // awdl0 rotates its MAC (and so its link-local address); keep the AAAA current.
                if ticks % 20 == 0 {
                    if let Some(a) = awdl_address().filter(|a| *a != current) {
                        current = a;
                        let o = a.octets();
                        DNSServiceUpdateRecord(conn, record, 0, 16, o.as_ptr().cast(), 120);
                    }
                }
            }
            DNSServiceRefDeallocate(conn); // also drops the service and sends goodbyes
        }
    });
    Ok(Advertisement { stop })
}

fn check(err: i32, what: &str) -> Result<()> {
    if err != 0 {
        bail!("{what} failed: {err}");
    }
    Ok(())
}

/// This Mac's link-local IPv6 address on awdl0.
pub fn awdl_address() -> Option<Ipv6Addr> {
    let mut found = None;
    // SAFETY: standard getifaddrs walk; the list is freed before returning.
    unsafe {
        let mut ifs: *mut libc::ifaddrs = ptr::null_mut();
        if libc::getifaddrs(&mut ifs) != 0 {
            return None;
        }
        let mut cur = ifs;
        while !cur.is_null() {
            let ifa = &*cur;
            let name = std::ffi::CStr::from_ptr(ifa.ifa_name);
            if name.to_bytes() == b"awdl0"
                && !ifa.ifa_addr.is_null()
                && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET6
            {
                let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                let mut octets = sin6.sin6_addr.s6_addr;
                // KAME-style embedded scope id in bytes 2..4 must be cleared.
                octets[2] = 0;
                octets[3] = 0;
                let a = Ipv6Addr::from(octets);
                if a.segments()[0] & 0xffc0 == 0xfe80 {
                    found = Some(a);
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifs);
    }
    found
}

/// What `browse` reports: a resolved service instance, or one that went away.
#[derive(Debug, Clone, PartialEq)]
pub enum Browsed {
    /// `addr` carries awdl0's scope id, which its link-local address needs.
    Found { name: String, host: String, addr: SocketAddrV6, txt: Vec<u8> },
    Lost { name: String },
}

/// Callback results, queued while mDNSResponder calls back and handled after.
enum Reply {
    Browse { add: bool, name: String },
    Resolved { name: String, host: String, port: u16, txt: Vec<u8> },
    Addr { name: String, addr: SocketAddrV6 },
}

/// Callback context: which instance an operation is for, and where replies go.
struct Op {
    name: String,
    out: *const RefCell<Vec<Reply>>,
}

fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: dns_sd hands callbacks NUL-terminated strings valid for the call.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// SAFETY (all three): `ctx` is the `Op` the operation was started with; it is freed only
/// after the operation is deallocated, and replies are queued on the browse thread.
extern "C" fn on_browse(_: DNSServiceRef, flags: u32, _: u32, err: i32, name: *const c_char, _: *const c_char, _: *const c_char, ctx: *mut c_void) {
    let op = unsafe { &*(ctx as *const Op) };
    if err == 0 {
        unsafe { &*op.out }.borrow_mut().push(Reply::Browse { add: flags & FLAGS_ADD != 0, name: cstr(name) });
    }
}

extern "C" fn on_resolve(
    _: DNSServiceRef, _: u32, _: u32, err: i32, _: *const c_char, host: *const c_char, port_be: u16, txt_len: u16,
    txt: *const u8, ctx: *mut c_void,
) {
    let op = unsafe { &*(ctx as *const Op) };
    if err == 0 {
        let txt = if txt.is_null() { Vec::new() } else { unsafe { std::slice::from_raw_parts(txt, txt_len as usize) }.to_vec() };
        let reply = Reply::Resolved { name: op.name.clone(), host: cstr(host), port: u16::from_be(port_be), txt };
        unsafe { &*op.out }.borrow_mut().push(reply);
    }
}

extern "C" fn on_addr(_: DNSServiceRef, flags: u32, iface: u32, err: i32, _: *const c_char, sa: *const libc::sockaddr, _: u32, ctx: *mut c_void) {
    let op = unsafe { &*(ctx as *const Op) };
    if err != 0 || flags & FLAGS_ADD == 0 || sa.is_null() || unsafe { (*sa).sa_family } as i32 != libc::AF_INET6 {
        return;
    }
    let sin6 = unsafe { &*(sa as *const libc::sockaddr_in6) };
    let scope = if sin6.sin6_scope_id != 0 { sin6.sin6_scope_id } else { iface };
    let addr = SocketAddrV6::new(Ipv6Addr::from(sin6.sin6_addr.s6_addr), 0, 0, scope);
    unsafe { &*op.out }.borrow_mut().push(Reply::Addr { name: op.name.clone(), addr });
}

/// Give up on a resolve or address lookup that gets no answer.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Browse `regtype` (e.g. `_airdrop._tcp`) on AWDL, resolving each instance to an address.
/// Runs until the receiver is dropped; reconnects if mDNSResponder restarts.
pub fn browse(regtype: &str) -> Result<mpsc::Receiver<Browsed>> {
    // SAFETY: if_nametoindex takes a NUL-terminated name.
    let iface = unsafe { libc::if_nametoindex(c"awdl0".as_ptr()) };
    if iface == 0 {
        bail!("no awdl0 interface");
    }
    let regtype = CString::new(regtype)?;
    let (tx, rx) = mpsc::channel(32);
    thread::spawn(move || {
        loop {
            if let Err(e) = browse_once(&regtype, iface, &tx) {
                log::warn!("AirDrop browsing: {e:#}");
            }
            if tx.is_closed() {
                break;
            }
            thread::sleep(Duration::from_secs(5));
        }
    });
    Ok(rx)
}

/// In-flight lookup per instance: (operation, its context, started, is the address step).
type Pending = HashMap<String, (DNSServiceRef, *mut Op, Instant, bool)>;

fn browse_once(regtype: &CStr, iface: u32, tx: &mpsc::Sender<Browsed>) -> Result<()> {
    let replies = RefCell::new(Vec::new());
    let new_op = |name: &str| Box::into_raw(Box::new(Op { name: name.into(), out: &replies }));
    let mut conn: DNSServiceRef = ptr::null_mut();
    let mut pending: Pending = HashMap::new();
    let mut hosts: HashMap<String, (String, u16, Vec<u8>)> = HashMap::new();
    let flags = FLAGS_SHARE_CONNECTION | FLAGS_INCLUDE_AWDL;
    // SAFETY: all operations share `conn` and are used only on this thread. Each `Op` is freed
    // only after its operation is deallocated, so callbacks never see a dangling context.
    unsafe {
        check(DNSServiceCreateConnection(&mut conn), "DNSServiceCreateConnection")?;
        let cancel = |(r, op, _, _): (DNSServiceRef, *mut Op, Instant, bool)| {
            DNSServiceRefDeallocate(r);
            drop(Box::from_raw(op));
        };
        let browse_op = new_op("");
        let mut browser = conn;
        let mut result = check(
            DNSServiceBrowse(&mut browser, flags, iface, regtype.as_ptr(), c"local.".as_ptr(), on_browse, browse_op.cast()),
            "DNSServiceBrowse",
        );
        let mut pfd = libc::pollfd { fd: DNSServiceRefSockFD(conn), events: libc::POLLIN, revents: 0 };
        while result.is_ok() && !tx.is_closed() {
            if libc::poll(&mut pfd, 1, 250) > 0 {
                let err = DNSServiceProcessResult(conn);
                if err != 0 {
                    result = Err(anyhow::anyhow!("mDNSResponder connection lost: {err}"));
                    break;
                }
            }
            let batch = std::mem::take(&mut *replies.borrow_mut());
            for reply in batch {
                let found = match reply {
                    Reply::Browse { add: true, name } => {
                        if let Some(p) = pending.remove(&name) {
                            cancel(p);
                        }
                        let Ok(cname) = CString::new(name.clone()) else { continue };
                        let op = new_op(&name);
                        let mut r = conn;
                        let err = DNSServiceResolve(&mut r, flags, iface, cname.as_ptr(), regtype.as_ptr(), c"local.".as_ptr(), on_resolve, op.cast());
                        if err == 0 {
                            pending.insert(name, (r, op, Instant::now(), false));
                        } else {
                            drop(Box::from_raw(op));
                            log::debug!("resolving {name}: {err}");
                        }
                        None
                    }
                    Reply::Browse { add: false, name } => {
                        if let Some(p) = pending.remove(&name) {
                            cancel(p);
                        }
                        hosts.remove(&name);
                        Some(Browsed::Lost { name })
                    }
                    Reply::Resolved { name, host, port, txt } => {
                        // Stale replies from an operation cancelled earlier in this batch are dropped.
                        if !pending.get(&name).is_some_and(|p| !p.3) {
                            continue;
                        }
                        cancel(pending.remove(&name).unwrap());
                        let Ok(chost) = CString::new(host.clone()) else { continue };
                        let op = new_op(&name);
                        let mut r = conn;
                        let err = DNSServiceGetAddrInfo(&mut r, flags, iface, PROTOCOL_IPV6, chost.as_ptr(), on_addr, op.cast());
                        if err == 0 {
                            pending.insert(name.clone(), (r, op, Instant::now(), true));
                            hosts.insert(name, (host, port, txt));
                        } else {
                            drop(Box::from_raw(op));
                            log::debug!("looking up {host}: {err}");
                        }
                        None
                    }
                    Reply::Addr { name, mut addr } => {
                        if !pending.get(&name).is_some_and(|p| p.3) {
                            continue;
                        }
                        cancel(pending.remove(&name).unwrap());
                        let Some((host, port, txt)) = hosts.get(&name).cloned() else { continue };
                        addr.set_port(port);
                        Some(Browsed::Found { name, host, addr, txt })
                    }
                };
                if let Some(ev) = found {
                    if tx.blocking_send(ev).is_err() {
                        break;
                    }
                }
            }
            let stale: Vec<String> = pending.iter().filter(|p| p.1 .2.elapsed() > LOOKUP_TIMEOUT).map(|p| p.0.clone()).collect();
            for name in stale {
                log::debug!("no answer resolving {name}");
                cancel(pending.remove(&name).unwrap());
            }
        }
        for (_, p) in pending.drain() {
            cancel(p);
        }
        DNSServiceRefDeallocate(conn); // also ends the browse
        drop(Box::from_raw(browse_op));
        result
    }
}

/// The value of `key=` in a DNS-SD TXT record (length-prefixed strings).
pub fn txt_value<'a>(txt: &'a [u8], key: &str) -> Option<&'a str> {
    let mut rest = txt;
    while let [len, tail @ ..] = rest {
        let entry = tail.get(..*len as usize)?;
        rest = &tail[entry.len()..];
        let entry = std::str::from_utf8(entry).ok()?;
        if let Some(v) = entry.strip_prefix(key).and_then(|e| e.strip_prefix('=')) {
            return Some(v);
        }
    }
    None
}
