//! Host side of the GNU linker-plugin API (ld-plugin.h): dlopen the
//! compiler's LTO plugin, offer it the transfer vector, feed it the IR
//! objects to claim, answer its symbol-resolution queries, and collect the
//! machine-code objects it produces.
//!
//! The ABI is the stable C interface both GCC's liblto_plugin and LLVM's
//! LLVMgold implement. It provides no user-data pointer for callbacks, so a
//! scoped thread-local pointer bridges each synchronous plugin call back to
//! the state owned by its `LtoPlugin`.

#![cfg_attr(windows, allow(dead_code))]

use anyhow::{Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::{cell::Cell, ptr};

// The GNU plugin ABI is a Unix file-descriptor interface. Windows PE links
// never enter it; retaining an uninhabited private placeholder keeps the
// public LtoPlugin type available without pulling Unix APIs into the build.
#[cfg(windows)]
struct OwnedFd;

// --- plugin-api.h constants -------------------------------------------------

const LDPS_OK: c_int = 0;
const LDPS_ERR: c_int = 3;

// Tag values from plugin-api.h — order is load-bearing (the plugin indexes
// the linker's callbacks by these).
const LDPT_NULL: c_int = 0;
const LDPT_API_VERSION: c_int = 1;
const LDPT_LINKER_OUTPUT: c_int = 3;
const LDPT_OPTION: c_int = 4;
const LDPT_REGISTER_CLAIM_FILE_HOOK: c_int = 5;
const LDPT_REGISTER_ALL_SYMBOLS_READ_HOOK: c_int = 6;
const LDPT_REGISTER_CLEANUP_HOOK: c_int = 7;
const LDPT_ADD_SYMBOLS: c_int = 8;
const LDPT_GET_SYMBOLS: c_int = 9;
const LDPT_ADD_INPUT_FILE: c_int = 10;
const LDPT_GET_INPUT_FILE: c_int = 12;
const LDPT_RELEASE_INPUT_FILE: c_int = 13;
const LDPT_MESSAGE: c_int = 11;
const LDPT_ADD_INPUT_LIBRARY: c_int = 14;
const LDPT_OUTPUT_NAME: c_int = 15;
const LDPT_SET_EXTRA_LIBRARY_PATH: c_int = 16;
const LDPT_GNU_LD_VERSION: c_int = 17;
const LDPT_GET_VIEW: c_int = 18;
const LDPT_GET_SYMBOLS_V2: c_int = 28;

// Symbol kinds (ld_plugin_symbol.def).
pub const LDPK_DEF: u8 = 0;
pub const LDPK_WEAKDEF: u8 = 1;
pub const LDPK_UNDEF: u8 = 2;
pub const LDPK_WEAKUNDEF: u8 = 3;
pub const LDPK_COMMON: u8 = 4;

// Resolutions (ld_plugin_symbol.resolution).
pub const LDPR_UNDEF: c_int = 1;
pub const LDPR_PREVAILING_DEF: c_int = 2;
/// Prevailing definition referenced only by other IR — the plugin owns it and
/// may internalize or dead-strip it if optimization makes it unreachable.
pub const LDPR_PREVAILING_DEF_IRONLY: c_int = 3;
pub const LDPR_PREEMPTED_REG: c_int = 4;
pub const LDPR_PREEMPTED_IR: c_int = 5;
pub const LDPR_RESOLVED_IR: c_int = 6;
pub const LDPR_RESOLVED_EXEC: c_int = 7;
pub const LDPR_RESOLVED_DYN: c_int = 8;

/// ld_plugin_output_file_type.
pub const LDPO_REL: c_int = 0;
pub const LDPO_EXEC: c_int = 1;
pub const LDPO_DYN: c_int = 2;
pub const LDPO_PIE: c_int = 3;

// --- ABI structs -------------------------------------------------------------

#[repr(C)]
struct LdPluginInputFile {
    name: *const c_char,
    fd: c_int,
    offset: i64,
    filesize: i64,
    handle: *mut c_void,
}

#[repr(C)]
struct LdPluginSymbol {
    name: *mut c_char,
    version: *mut c_char,
    // Little-endian layout of the old `int def` field.
    def: u8,
    symbol_type: u8,
    section_kind: u8,
    unused: u8,
    visibility: c_int,
    size: u64,
    comdat_key: *mut c_char,
    resolution: c_int,
}

#[repr(C)]
struct LdPluginTv {
    tag: c_int,
    // The union is pointer-sized; c_int values live in the low bytes.
    value: usize,
}

// --- linker-side state -------------------------------------------------------

/// One symbol reported by the plugin for a claimed file.
pub struct PluginSym {
    pub name: Vec<u8>,
    pub kind: u8,
    pub visibility: u8, // STV_* (already mapped from LDPV_*)
    pub size: u64,
    pub has_comdat: bool,
}

#[derive(Default)]
struct Claims {
    /// Per claimed handle: the symbols the plugin reported.
    syms: Vec<Vec<PluginSym>>,
    /// Per claimed handle: file contents for get_view.
    views: Vec<(*const u8, usize)>,
    /// Per claimed handle: name / backing fd / size, for get_input_file.
    /// (LLVMgold demands that callback and re-opens the IR through it.)
    input_names: Vec<CString>,
    input_fds: Vec<c_int>,
    input_sizes: Vec<i64>,
    /// Filled by the host before all_symbols_read: LDPR_* per (handle, sym).
    resolutions: Vec<Vec<c_int>>,
    /// Set while claim_file runs: the handle add_symbols may target.
    claiming: Option<usize>,
}

#[derive(Default)]
struct AddedInputs {
    files: Vec<PathBuf>,
    libraries: Vec<String>,
    extra_library_paths: Vec<PathBuf>,
}

/// Inputs produced or requested by the plugin after compilation.
pub struct GeneratedInputs {
    pub objects: Vec<PathBuf>,
    pub libraries: Vec<String>,
    pub library_paths: Vec<PathBuf>,
}

type ClaimFileHook = unsafe extern "C" fn(*const LdPluginInputFile, *mut c_int) -> c_int;
type AllSymbolsReadHook = unsafe extern "C" fn() -> c_int;
type CleanupHook = unsafe extern "C" fn() -> c_int;

#[derive(Default)]
struct Hooks {
    claim_file: Option<ClaimFileHook>,
    all_symbols_read: Option<AllSymbolsReadHook>,
    cleanup: Option<CleanupHook>,
}

struct CallbackContext {
    claims: *mut Claims,
    added_inputs: *mut AddedInputs,
    hooks: *mut Hooks,
}

thread_local! {
    /// The GNU plugin ABI does not carry host context through its callbacks.
    /// Plugins invoke them synchronously on the linker thread, so publish only
    /// the current call's borrowed values and restore the previous pointers on
    /// return. The state itself remains owned by `LtoPlugin`.
    static ACTIVE_CONTEXT: Cell<*mut CallbackContext> = const { Cell::new(ptr::null_mut()) };
}

struct RestoreCallbackContext {
    context: *mut CallbackContext,
}

impl Drop for RestoreCallbackContext {
    fn drop(&mut self) {
        ACTIVE_CONTEXT.with(|slot| slot.set(self.context));
    }
}

fn with_callback_context<R>(context: &mut CallbackContext, invoke: impl FnOnce() -> R) -> R {
    let previous = ACTIVE_CONTEXT.with(|slot| slot.replace(ptr::from_mut(context)));
    let _restore = RestoreCallbackContext { context: previous };
    invoke()
}

fn with_active_context<R>(f: impl FnOnce(&mut CallbackContext) -> R) -> Option<R> {
    ACTIVE_CONTEXT.with(|slot| {
        let context = slot.get();
        if context.is_null() {
            None
        } else {
            // SAFETY: `with_callback_context` installs a live stack context
            // only for the synchronous foreign call that can reach callbacks.
            Some(unsafe { f(&mut *context) })
        }
    })
}

fn with_active_claims<R>(f: impl FnOnce(&mut Claims) -> R) -> Option<R> {
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::claims` borrow
        // installed for this call, and callbacks run serially on this thread.
        unsafe { f(&mut *context.claims) }
    })
}

fn with_active_added_inputs<R>(f: impl FnOnce(&mut AddedInputs) -> R) -> Option<R> {
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::added_inputs`
        // borrow installed for this call; see `with_active_claims`.
        unsafe { f(&mut *context.added_inputs) }
    })
}

fn with_active_hooks<R>(f: impl FnOnce(&mut Hooks) -> R) -> Option<R> {
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::hooks` borrow
        // installed for this call; see `with_active_claims`.
        unsafe { f(&mut *context.hooks) }
    })
}

fn ldpv_to_stv(v: c_int) -> u8 {
    match v {
        1 => 3, // LDPV_PROTECTED -> STV_PROTECTED
        2 => 1, // LDPV_INTERNAL  -> STV_INTERNAL
        3 => 2, // LDPV_HIDDEN    -> STV_HIDDEN
        _ => 0, // LDPV_DEFAULT   -> STV_DEFAULT
    }
}

// --- callbacks the plugin invokes ---------------------------------------------

unsafe extern "C" fn cb_register_claim_file(handler: ClaimFileHook) -> c_int {
    with_active_hooks(|hooks| {
        hooks.claim_file = Some(handler);
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}
unsafe extern "C" fn cb_register_all_symbols_read(handler: AllSymbolsReadHook) -> c_int {
    with_active_hooks(|hooks| {
        hooks.all_symbols_read = Some(handler);
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}
unsafe extern "C" fn cb_register_cleanup(handler: CleanupHook) -> c_int {
    with_active_hooks(|hooks| {
        hooks.cleanup = Some(handler);
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

unsafe extern "C" fn cb_add_symbols(
    handle: *mut c_void,
    nsyms: c_int,
    syms: *const LdPluginSymbol,
) -> c_int {
    if nsyms < 0 || (nsyms != 0 && syms.is_null()) {
        return LDPS_ERR;
    }
    let idx = handle as usize;
    with_active_claims(|claims| {
        if claims.claiming != Some(idx) || claims.syms.get(idx).is_none() {
            return LDPS_ERR;
        }
        let mut out = Vec::with_capacity(nsyms as usize);
        for i in 0..nsyms as usize {
            // SAFETY: the plugin promises an nsyms-element symbol array.
            let symbol = unsafe { &*syms.add(i) };
            let name = if symbol.name.is_null() {
                Vec::new()
            } else {
                // SAFETY: plugin symbol names are NUL-terminated C strings.
                unsafe { CStr::from_ptr(symbol.name) }.to_bytes().to_vec()
            };
            out.push(PluginSym {
                name,
                kind: symbol.def,
                visibility: ldpv_to_stv(symbol.visibility),
                size: symbol.size,
                has_comdat: !symbol.comdat_key.is_null(),
            });
        }
        claims.syms[idx] = out;
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

unsafe extern "C" fn cb_get_symbols(
    handle: *mut c_void,
    nsyms: c_int,
    syms: *mut LdPluginSymbol,
) -> c_int {
    if nsyms < 0 || (nsyms != 0 && syms.is_null()) {
        return LDPS_ERR;
    }
    let idx = handle as usize;
    with_active_claims(|claims| {
        let Some(resolutions) = claims.resolutions.get(idx) else {
            return LDPS_ERR;
        };
        let count = nsyms as usize;
        if resolutions.len() < count {
            return LDPS_ERR;
        }
        for (i, &resolution) in resolutions[..count].iter().enumerate() {
            // SAFETY: the plugin promises an nsyms-element symbol array.
            unsafe { (*syms.add(i)).resolution = resolution };
        }
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

unsafe extern "C" fn cb_add_input_file(name: *const c_char) -> c_int {
    if name.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: the plugin supplies a non-null, NUL-terminated path.
    let Ok(s) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return LDPS_ERR;
    };
    with_active_added_inputs(|added_inputs| {
        added_inputs.files.push(PathBuf::from(s));
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

unsafe extern "C" fn cb_add_input_library(name: *const c_char) -> c_int {
    if name.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: the plugin supplies a non-null, NUL-terminated library name.
    let Ok(s) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return LDPS_ERR;
    };
    with_active_added_inputs(|added_inputs| {
        added_inputs.libraries.push(s.to_string());
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

unsafe extern "C" fn cb_set_extra_library_path(path: *const c_char) -> c_int {
    if path.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: the plugin supplies a non-null, NUL-terminated path.
    let Ok(s) = unsafe { CStr::from_ptr(path) }.to_str() else {
        return LDPS_ERR;
    };
    with_active_added_inputs(|added_inputs| {
        added_inputs.extra_library_paths.push(PathBuf::from(s));
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

/// Hand the plugin a real fd + name + size for a claimed handle. LLVMgold
/// requires this callback to be registered (it fails onload otherwise) and
/// re-reads the IR through it during codegen. The retained staging descriptor
/// is rewound before each handoff.
unsafe extern "C" fn cb_get_input_file(
    handle: *const c_void,
    file: *mut LdPluginInputFile,
) -> c_int {
    #[cfg(windows)]
    {
        let _ = (handle, file);
        return LDPS_ERR;
    }
    #[cfg(unix)]
    {
        if file.is_null() {
            return LDPS_ERR;
        }
        let idx = handle as usize;
        with_active_claims(|claims| {
            let (Some(name), Some(&fd), Some(&size)) = (
                claims.input_names.get(idx),
                claims.input_fds.get(idx),
                claims.input_sizes.get(idx),
            ) else {
                return LDPS_ERR;
            };
            // SAFETY: `fd` is a retained descriptor recorded by `claim`; no
            // Rust object borrows its seek position.
            if fd < 0 || unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
                return LDPS_ERR;
            }
            // SAFETY: file is non-null and points to plugin-owned writable storage.
            unsafe {
                (*file).name = name.as_ptr();
                (*file).fd = fd;
                (*file).offset = 0;
                (*file).filesize = size;
                (*file).handle = idx as *mut c_void;
            }
            LDPS_OK
        })
        .unwrap_or(LDPS_ERR)
    }
}

/// Counterpart to get_input_file. We keep the fd open for the plugin's whole
/// lifetime, so there is nothing to release per call.
unsafe extern "C" fn cb_release_input_file(_handle: *const c_void) -> c_int {
    LDPS_OK
}

unsafe extern "C" fn cb_get_view(handle: *mut c_void, viewp: *mut *const c_void) -> c_int {
    if viewp.is_null() {
        return LDPS_ERR;
    }
    let idx = handle as usize;
    with_active_claims(|claims| {
        match claims.views.get(idx) {
            Some(&(view, _len)) => {
                // SAFETY: viewp is non-null and the input view outlives the plugin.
                unsafe { *viewp = view.cast::<c_void>() };
                LDPS_OK
            }
            None => LDPS_ERR,
        }
    })
    .unwrap_or(LDPS_ERR)
}

/// The message callback is variadic in C; we accept only the fixed
/// arguments and print the raw format string — good enough for the
/// diagnostics the LTO plugins emit, without unstable c_variadic.
unsafe extern "C" fn cb_message(_level: c_int, fmt: *const c_char) -> c_int {
    if !fmt.is_null() {
        eprintln!(
            "bald: lto plugin: {}",
            // SAFETY: plugin-api.h requires the non-null format argument to
            // be a NUL-terminated C string for the duration of the callback.
            unsafe { CStr::from_ptr(fmt) }.to_string_lossy()
        );
    }
    LDPS_OK
}

// --- host API ------------------------------------------------------------------

/// An unnamed writable fd to stage a claimed file's bytes in.
///
/// The plugin API hands the plugin an fd plus an offset, and an archive
/// member has no standalone file to open — so the bytes need a file of their
/// own. Linux has `memfd_create` for exactly this; elsewhere an
/// immediately-unlinked temp file is the same object with a slower birth.
/// (The plugin itself is gold's `LLVMgold.so` and so Linux-only in practice;
/// this seam exists so the crate still *builds* everywhere.)
#[cfg(target_os = "linux")]
fn anon_fd() -> Result<OwnedFd> {
    let cname = CString::new("bald-lto-input")?;
    // SAFETY: `cname` is a valid NUL-terminated name, and the returned raw fd
    // is immediately checked and transferred to one `OwnedFd`.
    let raw = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `raw` is a newly created, successful descriptor with no owner.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(raw) })
}

/// Descriptor for a plugin claim, avoiding a second copy when the bytes
/// already have an exact standalone backing file.
///
/// Direct LTO objects are mmaped from their input path, so the plugin can read
/// that file directly. Archive members may retain a display name such as
/// `libfoo.a(member.o)`; the memfd fallback gives those bytes an independent
/// descriptor without requiring a filesystem extraction.
#[cfg(unix)]
fn claim_fd(name: &str, data: &[u8]) -> Result<OwnedFd> {
    if let Ok(file) = std::fs::File::open(Path::new(name))
        && file
            .metadata()
            .is_ok_and(|metadata| metadata.len() == data.len() as u64)
    {
        return Ok(file.into());
    }

    let fd = anon_fd()?;
    let mut written = 0usize;
    while written < data.len() {
        // SAFETY: `fd` is live, and the remaining slice is a valid readable
        // pointer/length pair for this synchronous write.
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                data[written..].as_ptr() as *const c_void,
                data.len() - written,
            )
        };
        if n <= 0 {
            bail!("writing LTO input to memfd failed");
        }
        written += usize::try_from(n).expect("positive write count fits usize");
    }
    // SAFETY: `fd` is live and exclusively staged by this function.
    if unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn anon_fd() -> Result<OwnedFd> {
    let mut tmpl: Vec<u8> = b"/tmp/bald-lto-input.XXXXXX\0".to_vec();
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr() as *mut c_char) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(raw) };
    // Unlink immediately: the open fd keeps the bytes alive, and nothing is
    // left behind to clean up on any exit path.
    unsafe { libc::unlink(tmpl.as_ptr() as *const c_char) };
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}

/// How long the plugin needs each claimed input's staging descriptor.
///
/// GCC's plugin records a real pathname during `claim_file` and later has
/// `lto-wrapper` reopen it. LLVMgold instead asks for the descriptor again
/// through `get_input_file` while doing in-process code generation.
#[derive(Clone, Copy)]
pub enum InputFdPolicy {
    ReleaseAfterClaim,
    RetainThroughFinish,
}

pub struct LtoPlugin<'link> {
    dl: *mut c_void,
    claims: Claims,
    added_inputs: AddedInputs,
    hooks: Hooks,
    /// CStrings the transfer vector points into; kept alive for the plugin.
    _strings: Vec<CString>,
    /// Staging descriptors retained for plugins that reread claimed inputs.
    _fds: Vec<OwnedFd>,
    input_fd_policy: InputFdPolicy,
    onload_complete: bool,
    cleanup_on_drop: bool,
    /// Claimed input views are stored as ABI pointers in `claims`; this ties
    /// those pointers to their real Rust owner without changing their layout.
    _input_lifetime: std::marker::PhantomData<&'link [u8]>,
}

impl<'link> LtoPlugin<'link> {
    fn invoke<R>(&mut self, invoke: impl FnOnce() -> R) -> R {
        let mut context = CallbackContext {
            claims: ptr::from_mut(&mut self.claims),
            added_inputs: ptr::from_mut(&mut self.added_inputs),
            hooks: ptr::from_mut(&mut self.hooks),
        };
        with_callback_context(&mut context, invoke)
    }

    /// dlopen the plugin and run its onload with the transfer vector.
    #[cfg(unix)]
    pub fn load(
        path: &str,
        options: &[String],
        output_name: &str,
        output_type: c_int,
        input_fd_policy: InputFdPolicy,
    ) -> Result<LtoPlugin<'link>> {
        let cpath = CString::new(path)?;
        // SAFETY: `cpath` is a live NUL-terminated path; the successful handle
        // is immediately installed in `LtoPlugin` for teardown on every path.
        let dl = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW) };
        if dl.is_null() {
            bail!("cannot dlopen LTO plugin {path}");
        }
        // Own the handle immediately so every subsequent `?` path closes it.
        let mut plugin = LtoPlugin {
            dl,
            claims: Claims::default(),
            added_inputs: AddedInputs::default(),
            hooks: Hooks::default(),
            _strings: Vec::new(),
            _fds: Vec::new(),
            input_fd_policy,
            onload_complete: false,
            cleanup_on_drop: true,
            _input_lifetime: std::marker::PhantomData,
        };
        let onload_name = CString::new("onload")?;
        // SAFETY: `dl` is live and `onload_name` is NUL-terminated.
        let onload = unsafe { libc::dlsym(dl, onload_name.as_ptr()) };
        if onload.is_null() {
            bail!("{path}: no onload entry point");
        }

        let mut tv: Vec<LdPluginTv> = Vec::new();
        let push_val = |tv: &mut Vec<LdPluginTv>, tag, v: c_int| {
            tv.push(LdPluginTv {
                tag,
                value: v as usize,
            });
        };
        let push_str =
            |tv: &mut Vec<LdPluginTv>, strings: &mut Vec<CString>, tag, s: &str| -> Result<()> {
                let c = CString::new(s)?;
                tv.push(LdPluginTv {
                    tag,
                    value: c.as_ptr() as usize,
                });
                strings.push(c);
                Ok(())
            };
        let push_fn = |tv: &mut Vec<LdPluginTv>, tag, f: usize| {
            tv.push(LdPluginTv { tag, value: f });
        };

        push_val(&mut tv, LDPT_API_VERSION, 1);
        push_val(&mut tv, LDPT_GNU_LD_VERSION, 23900);
        push_val(&mut tv, LDPT_LINKER_OUTPUT, output_type);
        push_str(&mut tv, &mut plugin._strings, LDPT_OUTPUT_NAME, output_name)?;
        for opt in options {
            push_str(&mut tv, &mut plugin._strings, LDPT_OPTION, opt)?;
        }
        push_fn(
            &mut tv,
            LDPT_REGISTER_CLAIM_FILE_HOOK,
            cb_register_claim_file as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_REGISTER_ALL_SYMBOLS_READ_HOOK,
            cb_register_all_symbols_read as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_REGISTER_CLEANUP_HOOK,
            cb_register_cleanup as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_ADD_SYMBOLS,
            cb_add_symbols as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_GET_SYMBOLS,
            cb_get_symbols as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_GET_SYMBOLS_V2,
            cb_get_symbols as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_ADD_INPUT_FILE,
            cb_add_input_file as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_GET_INPUT_FILE,
            cb_get_input_file as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_RELEASE_INPUT_FILE,
            cb_release_input_file as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_ADD_INPUT_LIBRARY,
            cb_add_input_library as *const () as usize,
        );
        push_fn(
            &mut tv,
            LDPT_SET_EXTRA_LIBRARY_PATH,
            cb_set_extra_library_path as *const () as usize,
        );
        push_fn(&mut tv, LDPT_GET_VIEW, cb_get_view as *const () as usize);
        push_fn(&mut tv, LDPT_MESSAGE, cb_message as *const () as usize);
        tv.push(LdPluginTv {
            tag: LDPT_NULL,
            value: 0,
        });

        // SAFETY: plugin-api.h defines the exported `onload` symbol with this
        // exact C signature. The null case was rejected above.
        let onload: unsafe extern "C" fn(*const LdPluginTv) -> c_int =
            unsafe { std::mem::transmute(onload) };
        let rc = plugin.invoke(|| {
            // SAFETY: the transfer vector is terminated by LDPT_NULL and its
            // strings and callbacks remain live throughout the synchronous call.
            unsafe { onload(tv.as_ptr()) }
        });
        if rc != LDPS_OK {
            bail!("{path}: onload failed ({rc})");
        }
        plugin.onload_complete = true;
        if plugin.hooks.claim_file.is_none() {
            bail!("{path}: plugin registered no claim-file hook");
        }
        Ok(plugin)
    }

    /// The GNU linker-plugin ABI exchanges Unix file descriptors and its
    /// production implementations are shared objects. PE/COFF links do not
    /// use it; diagnose an explicitly requested ELF LTO plugin instead of
    /// compromising the native Windows linker path with emulation.
    #[cfg(windows)]
    pub fn load(
        path: &str,
        _options: &[String],
        _output_name: &str,
        _output_type: c_int,
        input_fd_policy: InputFdPolicy,
    ) -> Result<LtoPlugin<'link>> {
        let _ = input_fd_policy;
        bail!("GNU LTO plugin {path} is unavailable on Windows")
    }

    /// Offer one file to the plugin. Returns the claim handle if claimed.
    #[cfg(unix)]
    pub fn claim(&mut self, name: &str, data: &'link [u8]) -> Result<Option<usize>> {
        // Normal inputs already have exact standalone backing files. Reuse
        // them instead of copying every IR object into a memfd; the fallback
        // still supports non-file callers of this crate.
        let file_size = i64::try_from(data.len())
            .map_err(|_| anyhow::anyhow!("{name}: LTO input is too large for the plugin ABI"))?;
        let fd = claim_fd(name, data)?;
        let cfile_name = CString::new(name)?;
        let idx = self.claims.syms.len();
        self.claims.syms.push(Vec::new());
        self.claims.views.push((data.as_ptr(), data.len()));
        self.claims.claiming = Some(idx);
        // Record the name/fd/size for get_input_file, which the plugin may
        // call from inside claim_file — so publish it before invoking the hook.
        self.claims.input_names.push(cfile_name);
        self.claims.input_fds.push(fd.as_raw_fd());
        self.claims.input_sizes.push(file_size);

        let file = LdPluginInputFile {
            name: self.claims.input_names[idx].as_ptr(),
            fd: fd.as_raw_fd(),
            offset: 0,
            filesize: file_size,
            handle: idx as *mut c_void,
        };
        let claim = self
            .hooks
            .claim_file
            .ok_or_else(|| anyhow::anyhow!("LTO plugin registered no claim-file hook"))?;
        let mut claimed: c_int = 0;
        let rc = self.invoke(|| {
            // SAFETY: the typed hook was registered by this live plugin; both
            // ABI records remain writable/live for the synchronous callback.
            unsafe { claim(&file, &mut claimed) }
        });
        self.claims.claiming = None;
        if rc != LDPS_OK {
            self.claims.input_fds[idx] = -1;
            bail!("{name}: LTO plugin claim_file failed ({rc})");
        }
        // `claimed` is the plugin API's authoritative answer.  LLVMgold does
        // not necessarily call add_symbols for a valid bitcode module that
        // contains no externally visible symbols, but it still claims the
        // file and reads it again during all_symbols_read.  Requiring an
        // add_symbols callback here misclassified such modules as unclaimed
        // and, worse, closed the descriptor LLVMgold still owned.
        let is_claimed = claimed != 0;
        let retain =
            is_claimed && matches!(self.input_fd_policy, InputFdPolicy::RetainThroughFinish);
        if !retain {
            // Prevent a later get_input_file callback from returning a stale
            // descriptor number after `fd` is dropped below.
            self.claims.input_fds[idx] = -1;
        }
        if retain {
            self._fds.push(fd);
        }
        Ok(is_claimed.then_some(idx))
    }

    #[cfg(windows)]
    pub fn claim(&mut self, name: &str, _data: &'link [u8]) -> Result<Option<usize>> {
        let _ = self;
        bail!("GNU LTO input {name} is unavailable on Windows")
    }

    /// Move a claimed file's symbol summary into the linker-side resolver.
    ///
    /// The plugin owns its original `ld_plugin_symbol` array and supplies it
    /// again to `get_symbols`; our callback needs only the resolution vector.
    /// Keeping a second deep copy here therefore duplicated every symbol name
    /// for the whole LTO link without serving a later callback.
    pub fn take_symbols(&mut self, handle: usize) -> Vec<PluginSym> {
        std::mem::take(&mut self.claims.syms[handle])
    }

    /// Provide per-symbol resolutions and run the compilation. Returns the
    /// generated object files and any pass-through libraries.
    pub fn finish(&mut self, resolutions: Vec<(usize, Vec<c_int>)>) -> Result<GeneratedInputs> {
        // Index by handle: every offered file consumed a handle, but only
        // claimed ones carry resolutions.
        let mut by_handle = vec![Vec::new(); self.claims.syms.len()];
        for (handle, resolution) in resolutions {
            let Some(slot) = by_handle.get_mut(handle) else {
                bail!("invalid LTO resolution handle {handle}");
            };
            *slot = resolution;
        }
        self.claims.resolutions = by_handle;
        let all_read = self
            .hooks
            .all_symbols_read
            .ok_or_else(|| anyhow::anyhow!("LTO plugin registered no all-symbols-read hook"))?;
        let rc = self.invoke(|| {
            // SAFETY: this typed hook was registered by the live plugin and
            // the scoped callback context is installed by `invoke`.
            unsafe { all_read() }
        });
        if rc != LDPS_OK {
            bail!("LTO plugin compilation failed ({rc})");
        }
        if self.added_inputs.files.is_empty() {
            bail!("LTO plugin produced no object files");
        }
        Ok(GeneratedInputs {
            objects: std::mem::take(&mut self.added_inputs.files),
            libraries: std::mem::take(&mut self.added_inputs.libraries),
            library_paths: std::mem::take(&mut self.added_inputs.extra_library_paths),
        })
    }

    /// Preserve plugin-created temporaries if this value is dropped while an
    /// operation is unwinding. Explicit `cleanup` still honors its contract.
    pub fn preserve_temporaries_on_drop(&mut self) {
        self.cleanup_on_drop = false;
    }

    /// Let the plugin delete its temporary files. Call after the output is
    /// fully written.
    #[cfg(unix)]
    pub fn cleanup(&mut self) -> Result<()> {
        self.teardown(true)
    }

    #[cfg(windows)]
    pub fn cleanup(&mut self) -> Result<()> {
        let _ = self;
        Ok(())
    }

    #[cfg(unix)]
    fn teardown(&mut self, run_cleanup: bool) -> Result<()> {
        if self.dl.is_null() {
            return Ok(());
        }

        let cleanup = if run_cleanup && self.onload_complete {
            self.hooks.cleanup
        } else {
            None
        };
        let cleanup_rc = cleanup.map(|cleanup| {
            self.invoke(|| {
                // SAFETY: the typed hook belongs to the still-loaded plugin;
                // `invoke` installs the callback context it may use.
                unsafe { cleanup() }
            })
        });
        self.onload_complete = false;

        let dl = std::mem::replace(&mut self.dl, ptr::null_mut());
        // SAFETY: `dl` is the non-null handle uniquely owned by this plugin;
        // it was replaced before closing to make teardown idempotent.
        let close_rc = unsafe { libc::dlclose(dl) };
        self._fds.clear();

        match (cleanup_rc, close_rc) {
            (Some(rc), close) if rc != LDPS_OK && close != 0 => {
                bail!("LTO plugin cleanup failed ({rc}) and unloading the plugin failed")
            }
            (Some(rc), _) if rc != LDPS_OK => bail!("LTO plugin cleanup failed ({rc})"),
            (_, close) if close != 0 => bail!("unloading LTO plugin failed"),
            _ => Ok(()),
        }
    }
}

impl Drop for LtoPlugin<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = self.teardown(self.cleanup_on_drop);
        }
    }
}

// --- synthetic resolution objects ---------------------------------------------

/// Build a minimal in-memory ELF object whose symbol table mirrors what the
/// plugin reported for one claimed file, so the ordinary resolver can rank
/// IR definitions against regular objects and DSOs. COMDAT-keyed
/// definitions become weak: first-wins approximates prevailing-copy
/// selection without duplicate-symbol errors.
pub fn synthetic_object(syms: &[PluginSym]) -> Vec<u8> {
    use bald_elf::{
        ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_REL, EV_CURRENT, SHF_ALLOC,
        SHF_EXECINSTR, SHN_COMMON, SHN_UNDEF, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL,
        STB_WEAK, STT_NOTYPE,
    };
    use bald_elf_abi::{Ehdr, Shdr, Sym};
    let mut strtab: Vec<u8> = vec![0];
    let mut symtab: Vec<Sym> = vec![bytemuck::Zeroable::zeroed()];
    for s in syms {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(&s.name);
        strtab.push(0);
        let weak = s.kind == LDPK_WEAKDEF || s.kind == LDPK_WEAKUNDEF || s.has_comdat;
        let bind = if weak { STB_WEAK } else { STB_GLOBAL };
        let (shndx, value, size) = match s.kind {
            LDPK_DEF | LDPK_WEAKDEF => (1u16, 0u64, s.size),
            LDPK_COMMON => (SHN_COMMON, 8, s.size.max(1)),
            _ => (SHN_UNDEF, 0, 0),
        };
        symtab.push(Sym {
            st_name: name_off,
            st_info: (bind << 4) | STT_NOTYPE,
            st_other: s.visibility,
            st_shndx: shndx,
            st_value: value,
            st_size: size,
        });
    }

    let shstrtab: &[u8] = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let ehdr_size = 64usize;
    let shnum = 5usize;
    let shoff = ehdr_size;
    let sym_off = shoff + shnum * 64;
    let sym_bytes: &[u8] = bytemuck::cast_slice(&symtab);
    let str_off = sym_off + sym_bytes.len();
    let shstr_off = str_off + strtab.len();
    let total = shstr_off + shstrtab.len();

    let mut out = vec![0u8; total];
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: EM_X86_64,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff as u64,
        e_flags: 0,
        e_ehsize: 64,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: 64,
        e_shnum: shnum as u16,
        e_shstrndx: 4,
    };
    out[..64].copy_from_slice(bytemuck::bytes_of(&ehdr));
    let shdr = |name, ty, flags, off: usize, size: usize, link, info, entsize| Shdr {
        sh_name: name,
        sh_type: ty,
        sh_flags: flags,
        sh_addr: 0,
        sh_offset: off as u64,
        sh_size: size as u64,
        sh_link: link,
        sh_info: info,
        sh_addralign: 1,
        sh_entsize: entsize,
    };
    let shdrs = [
        bytemuck::Zeroable::zeroed(),
        shdr(1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, 0, 0, 0, 0),
        shdr(7, SHT_SYMTAB, 0, sym_off, sym_bytes.len(), 3, 1, 24),
        shdr(15, SHT_STRTAB, 0, str_off, strtab.len(), 0, 0, 0),
        shdr(23, SHT_STRTAB, 0, shstr_off, shstrtab.len(), 0, 0, 0),
    ];
    out[shoff..shoff + 5 * 64].copy_from_slice(bytemuck::cast_slice(&shdrs));
    out[sym_off..sym_off + sym_bytes.len()].copy_from_slice(sym_bytes);
    out[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    out[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn registered_claim_hook(
        _file: *const LdPluginInputFile,
        _claimed: *mut c_int,
    ) -> c_int {
        LDPS_OK
    }

    unsafe extern "C" fn registered_cleanup_hook() -> c_int {
        LDPS_OK
    }

    fn add_input_file(name: &CStr) -> c_int {
        // SAFETY: `name` supplies the live NUL-terminated pointer required by
        // the callback; callback context is independently validated inside it.
        unsafe { cb_add_input_file(name.as_ptr()) }
    }

    fn register_claim_file() -> c_int {
        // SAFETY: the test hook has exactly the typed registration signature.
        unsafe { cb_register_claim_file(registered_claim_hook) }
    }

    fn register_cleanup() -> c_int {
        // SAFETY: the test hook has exactly the typed registration signature.
        unsafe { cb_register_cleanup(registered_cleanup_hook) }
    }

    #[test]
    fn callbacks_use_only_the_scoped_plugin_state() {
        let mut first_claims = Claims::default();
        let mut first_added_inputs = AddedInputs::default();
        let mut first_hooks = Hooks::default();
        let mut second_claims = Claims::default();
        let mut second_added_inputs = AddedInputs::default();
        let mut second_hooks = Hooks::default();
        let first_file = CString::new("first.o").unwrap();
        let second_file = CString::new("second.o").unwrap();
        let mut first_context = CallbackContext {
            claims: ptr::from_mut(&mut first_claims),
            added_inputs: ptr::from_mut(&mut first_added_inputs),
            hooks: ptr::from_mut(&mut first_hooks),
        };
        let mut second_context = CallbackContext {
            claims: ptr::from_mut(&mut second_claims),
            added_inputs: ptr::from_mut(&mut second_added_inputs),
            hooks: ptr::from_mut(&mut second_hooks),
        };

        assert_eq!(add_input_file(&first_file), LDPS_ERR);
        with_callback_context(&mut first_context, || {
            assert_eq!(register_claim_file(), LDPS_OK);
            assert_eq!(add_input_file(&first_file), LDPS_OK);
            with_callback_context(&mut second_context, || {
                assert_eq!(register_cleanup(), LDPS_OK);
                assert_eq!(add_input_file(&second_file), LDPS_OK);
            });
            assert_eq!(add_input_file(&first_file), LDPS_OK);
        });

        assert_eq!(
            first_hooks.claim_file.map(|hook| hook as usize),
            Some(registered_claim_hook as *const () as usize)
        );
        assert!(first_hooks.cleanup.is_none());
        assert!(second_hooks.claim_file.is_none());
        assert_eq!(
            second_hooks.cleanup.map(|hook| hook as usize),
            Some(registered_cleanup_hook as *const () as usize)
        );
        assert_eq!(
            first_added_inputs.files,
            [PathBuf::from("first.o"), PathBuf::from("first.o")]
        );
        assert_eq!(second_added_inputs.files, [PathBuf::from("second.o")]);
        assert_eq!(add_input_file(&first_file), LDPS_ERR);
    }

    #[test]
    #[cfg(unix)]
    fn staging_descriptor_is_close_on_exec() {
        let fd = anon_fd().expect("create LTO staging descriptor");
        // SAFETY: `fd` is a live descriptor and F_GETFD has no pointer args.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0,
            "F_GETFD failed: {}",
            std::io::Error::last_os_error()
        );
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn plugin_symbol_kind_values_match_the_gnu_abi() {
        assert_eq!(
            [
                LDPK_DEF,
                LDPK_WEAKDEF,
                LDPK_UNDEF,
                LDPK_WEAKUNDEF,
                LDPK_COMMON,
            ],
            [0, 1, 2, 3, 4]
        );
    }
}
