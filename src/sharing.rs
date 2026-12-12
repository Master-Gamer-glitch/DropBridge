//! Wakes nearby iPhones for AirDrop. iPhones only advertise `_airdrop._tcp` while an Apple device
//! nearby is looking (Finder's AirDrop window does this). `wake` asks sharingd to look, with no
//! window, through the private Sharing.framework browser Finder uses. If the framework or its
//! symbols are missing (a future macOS), it logs once and does nothing.

use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

type Ref = *mut c_void;
type Callback = extern "C" fn(Ref, Ref, *const c_void, usize, isize, *mut c_void);

/// CFRuntime-style client context; the browser keeps a pointer to it, so it lives in a static.
#[repr(C)]
struct Context {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    describe: *const c_void,
}

// SAFETY: all null; never written.
unsafe impl Sync for Context {}

static CONTEXT: Context =
    Context { version: 0, info: std::ptr::null_mut(), retain: std::ptr::null(), release: std::ptr::null(), describe: std::ptr::null() };

struct Api {
    create: extern "C" fn(*const c_void, *const c_void) -> Ref,
    set_client: extern "C" fn(Ref, Callback, *const Context),
    set_queue: extern "C" fn(Ref, *mut c_void),
    root: extern "C" fn(Ref) -> Ref,
    open: extern "C" fn(Ref, Ref, *const c_void, usize),
    close: extern "C" fn(Ref, Ref),
    kind: *const c_void,
}

// SAFETY: function pointers and an immutable CFString constant.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: *const c_void);
}

extern "C" {
    fn dispatch_get_global_queue(identifier: isize, flags: usize) -> *mut c_void;
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let api = load();
        if api.is_none() {
            log::warn!("can't wake iPhones for AirDrop on this macOS; open Finder → AirDrop to make them show up");
        }
        api
    })
    .as_ref()
}

fn load() -> Option<Api> {
    // SAFETY: dlopen/dlsym with NUL-terminated names; each symbol is cast to the signature
    // Finder's Sharing.framework browser has had since OS X 10.7.
    unsafe {
        let h = libc::dlopen(c"/System/Library/PrivateFrameworks/Sharing.framework/Sharing".as_ptr(), libc::RTLD_NOW);
        if h.is_null() {
            return None;
        }
        let sym = |name: &CStr| {
            let p = libc::dlsym(h, name.as_ptr());
            (!p.is_null()).then_some(p)
        };
        let kind = sym(c"kSFBrowserKindAirDrop")?.cast::<*const c_void>().read();
        Some(Api {
            create: std::mem::transmute(sym(c"SFBrowserCreate")?),
            set_client: std::mem::transmute(sym(c"SFBrowserSetClient")?),
            set_queue: std::mem::transmute(sym(c"SFBrowserSetDispatchQueue")?),
            root: std::mem::transmute(sym(c"SFBrowserGetRootNode")?),
            open: std::mem::transmute(sym(c"SFBrowserOpenNode")?),
            close: std::mem::transmute(sym(c"SFBrowserCloseNode")?),
            kind,
        })
    }
}

extern "C" fn ignore(_: Ref, _: Ref, _: *const c_void, _: usize, _: isize, _: *mut c_void) {}

struct Browser(Ref, Ref);
// SAFETY: the browser is only touched from the task that owns it; callbacks run on a GCD queue.
unsafe impl Send for Browser {}

static WAKING: AtomicBool = AtomicBool::new(false);

/// Has sharingd look for AirDrop devices for `how_long`, which makes nearby iPhones advertise.
/// A call while one is running does nothing.
pub async fn wake(how_long: Duration) {
    let Some(api) = api() else { return };
    if WAKING.swap(true, Ordering::AcqRel) {
        return;
    }
    // SAFETY: calls follow Finder's use of the browser: create, set client and queue, open the
    // root node; later close it and release the browser.
    let browser = unsafe {
        let b = (api.create)(std::ptr::null(), api.kind);
        if b.is_null() {
            WAKING.store(false, Ordering::Release);
            return;
        }
        (api.set_client)(b, ignore, &CONTEXT);
        (api.set_queue)(b, dispatch_get_global_queue(0, 0));
        let root = (api.root)(b);
        (api.open)(b, root, std::ptr::null(), 0);
        Browser(b, root)
    };
    log::debug!("looking for AirDrop devices for {}s", how_long.as_secs());
    tokio::time::sleep(how_long).await;
    // SAFETY: closes what was opened above, once.
    unsafe {
        (api.close)(browser.0, browser.1);
        CFRelease(browser.0);
    }
    WAKING.store(false, Ordering::Release);
}
