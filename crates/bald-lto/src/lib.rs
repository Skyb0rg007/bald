//! GNU linker-plugin host: claims IR, resolves symbols, collects native objects.
//! Synchronous callbacks use scoped thread-local state because the ABI has no user data.

#![cfg_attr(windows, allow(dead_code))]

use anyhow::{Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(unix)]
mod plugin_copy;
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;

use bald_input_file_name::path as native_path;
#[cfg(unix)]
use bald_lto_abi::OnloadFailed;
#[cfg(all(unix, not(all(target_vendor = "apple", target_arch = "aarch64"))))]
use bald_lto_abi::format_message;
use bald_lto_abi::{LDPL_ERROR, LDPL_FATAL, LDPL_WARNING, PluginSym};
use std::{cell::Cell, ptr};

// The Unix plugin ABI keeps an uninhabited descriptor placeholder on Windows.
#[cfg(windows)]
struct OwnedFd;

pub const ENABLED: bool = cfg!(feature = "lto");
const LDPS_OK: c_int = 0;
const LDPS_NO_SYMS: c_int = 1;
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
const LDPT_GET_SYMBOLS_V2: c_int = 25;
const LDPT_GET_SYMBOLS_V3: c_int = 28;
const LDPT_GET_WRAP_SYMBOLS: c_int = 32;
const LDPT_REGISTER_CLAIM_FILE_HOOK_V2: c_int = 35;

use bald_lto_abi::plugin::{ClaimFileHook, ClaimFileHookV2, LdPluginInputFile, LdPluginSymbol, ldpv_to_stv};
#[cfg(unix)]
use bald_lto_abi::plugin::{LdPluginTv, invoke_claim};

// --- linker-side state -------------------------------------------------------

#[derive(Default)]
struct Claims {
    /// Actual-use claims require output; symbol-table-only v2 probes do not.
    known_used: usize,
    /// Per claimed handle: the symbols the plugin reported.
    syms: Vec<Vec<PluginSym>>,
    comdat_keys: Vec<Vec<(usize, Vec<u8>)>>,
    /// Per claimed handle: file contents for get_view.
    views: Vec<*const u8>,
    /// Per claimed handle: name / backing fd / size, for get_input_file.
    /// (LLVMgold demands that callback and re-opens the IR through it.)
    input_names: Vec<CString>,
    input_fds: Vec<c_int>,
    input_sizes: Vec<i64>,
    /// Filled by the host before all_symbols_read: LDPR_* per (handle, sym).
    resolutions: Vec<Vec<c_int>>,
    /// Set while claim_file runs: the handle add_symbols may target.
    claiming: Option<usize>,
    zero_sized_common: bool,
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

type AllSymbolsReadHook = unsafe extern "C" fn() -> c_int;
type CleanupHook = unsafe extern "C" fn() -> c_int;

#[derive(Default)]
struct Hooks {
    claim_file: Option<ClaimFileHook>,
    claim_file_v2: Option<ClaimFileHookV2>,
    all_symbols_read: Option<AllSymbolsReadHook>,
    cleanup: Option<CleanupHook>,
}

/// What the host tells the plugin outside any one file, and what the plugin
/// reports back about the link as a whole.
#[derive(Default)]
struct HostState {
    /// `--wrap` names for get_wrap_symbols; they point into `_strings`.
    wrap_symbols: Vec<*const c_char>,
    /// LDPL_ERROR messages, which fail the link once the plugin returns.
    errors: Vec<String>,
}

struct CallbackContext {
    claims: *mut Claims,
    added_inputs: *mut AddedInputs,
    hooks: *mut Hooks,
    host: *mut HostState,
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

/// Record native plugin paths and library names in the active call.
fn add_input(name: *const c_char, add: impl FnOnce(&mut AddedInputs, &str)) -> c_int {
    if name.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: the plugin supplies a non-null, NUL-terminated string.
    let s = bald_input_file_name::encode(unsafe { CStr::from_ptr(name) }.to_bytes());
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::added_inputs`
        // borrow installed for this call; see `with_active_claims`.
        add(unsafe { &mut *context.added_inputs }, &s);
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

fn register_hook(register: impl FnOnce(&mut Hooks)) -> c_int {
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::hooks` borrow
        // installed for this call; see `with_active_claims`.
        register(unsafe { &mut *context.hooks });
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

fn with_host_state<R>(f: impl FnOnce(&mut HostState) -> R) -> Option<R> {
    with_active_context(|context| {
        // SAFETY: the context contains the live `LtoPlugin::host` borrow
        // installed for this call; see `with_active_claims`.
        unsafe { f(&mut *context.host) }
    })
}

// --- callbacks the plugin invokes ---------------------------------------------

unsafe extern "C" fn cb_register_claim_file(handler: ClaimFileHook) -> c_int {
    register_hook(|hooks| hooks.claim_file = Some(handler))
}
unsafe extern "C" fn cb_register_claim_file_v2(handler: ClaimFileHookV2) -> c_int {
    register_hook(|hooks| hooks.claim_file_v2 = Some(handler))
}
unsafe extern "C" fn cb_register_all_symbols_read(handler: AllSymbolsReadHook) -> c_int {
    register_hook(|hooks| hooks.all_symbols_read = Some(handler))
}
unsafe extern "C" fn cb_register_cleanup(handler: CleanupHook) -> c_int {
    register_hook(|hooks| hooks.cleanup = Some(handler))
}

unsafe extern "C" fn cb_add_symbols(handle: *mut c_void, nsyms: c_int, syms: *const LdPluginSymbol) -> c_int {
    if nsyms < 0 || (nsyms != 0 && syms.is_null()) {
        return LDPS_ERR;
    }
    let idx = handle as usize;
    with_active_claims(|claims| {
        if claims.claiming != Some(idx) || claims.syms.get(idx).is_none() {
            return LDPS_ERR;
        }
        let mut out = Vec::with_capacity(nsyms as usize);
        let mut keys = Vec::new();
        for i in 0..nsyms as usize {
            // SAFETY: the plugin promises an nsyms-element symbol array.
            let symbol = unsafe { &*syms.add(i) };
            let name = if symbol.name.is_null() {
                Vec::new()
            } else {
                // SAFETY: plugin symbol names are NUL-terminated C strings.
                unsafe { CStr::from_ptr(symbol.name) }.to_bytes().to_vec()
            };
            if !symbol.comdat_key.is_null() {
                // SAFETY: plugin COMDAT keys are NUL-terminated C strings.
                let key = unsafe { CStr::from_ptr(symbol.comdat_key) }.to_bytes();
                if key != name {
                    keys.push((i, key.to_vec()));
                }
            }
            claims.zero_sized_common |= symbol.def == bald_lto_abi::LDPK_COMMON && symbol.size == 0;
            out.push(PluginSym {
                name,
                kind: symbol.def,
                visibility: ldpv_to_stv(symbol.visibility),
                size: symbol.size,
                has_comdat: !symbol.comdat_key.is_null(),
            });
        }
        claims.syms[idx] = out;
        claims.comdat_keys[idx] = keys;
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

/// `get_symbols`; version 3 reports a claimed file the link did not use (one
/// with no resolutions) as `LDPS_NO_SYMS` where the older versions fail.
unsafe extern "C" fn cb_get_symbols<const V3: bool>(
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
        if V3 && count > 0 && resolutions.is_empty() {
            return LDPS_NO_SYMS;
        }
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
    add_input(name, |added, s| added.files.push(native_path(s).into_owned()))
}

unsafe extern "C" fn cb_add_input_library(name: *const c_char) -> c_int {
    add_input(name, |added, s| added.libraries.push(s.to_string()))
}

unsafe extern "C" fn cb_set_extra_library_path(path: *const c_char) -> c_int {
    add_input(path, |added, s| added.extra_library_paths.push(native_path(s).into_owned()))
}

/// Hand the plugin a real fd + name + size for a claimed handle. LLVMgold
/// requires this callback to be registered (it fails onload otherwise) and
/// re-reads the IR through it during codegen. The retained staging descriptor
/// is rewound before each handoff.
unsafe extern "C" fn cb_get_input_file(handle: *const c_void, file: *mut LdPluginInputFile) -> c_int {
    #[cfg(windows)]
    {
        let _ = (handle, file);
        LDPS_ERR
    }
    #[cfg(unix)]
    {
        if file.is_null() {
            return LDPS_ERR;
        }
        let idx = handle as usize;
        with_active_claims(|claims| {
            let (Some(name), Some(&fd), Some(&size)) =
                (claims.input_names.get(idx), claims.input_fds.get(idx), claims.input_sizes.get(idx))
            else {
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
            Some(&view) => {
                // SAFETY: viewp is non-null and the input view outlives the plugin.
                unsafe { *viewp = view.cast::<c_void>() };
                LDPS_OK
            }
            None => LDPS_ERR,
        }
    })
    .unwrap_or(LDPS_ERR)
}

/// Hand LLVMgold the `--wrap` names, so it neither inlines a wrapped
/// function nor binds references to it inside the merged module: the
/// references must survive to be redirected to `__wrap_` after code
/// generation.
unsafe extern "C" fn cb_get_wrap_symbols(count: *mut u64, list: *mut *const *const c_char) -> c_int {
    if count.is_null() || list.is_null() {
        return LDPS_ERR;
    }
    with_host_state(|host| {
        // SAFETY: both out-pointers are non-null plugin-owned storage; the
        // name array lives in the plugin's `HostState` until teardown.
        unsafe {
            *count = host.wrap_symbols.len() as u64;
            *list = host.wrap_symbols.as_ptr();
        }
        LDPS_OK
    })
    .unwrap_or(LDPS_ERR)
}

/// plugin-api.h declares the message callback variadic, which stable Rust
/// cannot define. On the C ABIs the GNU plugin interface runs on, unnamed
/// integer and pointer arguments travel exactly where further named ones
/// would (the first few in registers, then consecutive stack words), so the
/// callback names eight words and hands them to the C library's own printf.
/// The plugins pass strings and integers only. Apple's arm64 ABI puts every
/// unnamed argument on the stack, so there the format is printed as is.
#[cfg(all(unix, not(all(target_vendor = "apple", target_arch = "aarch64"))))]
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn cb_message(
    level: c_int,
    format: *const c_char,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
    a7: usize,
) -> c_int {
    if format.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: the plugin passes a NUL-terminated format and the arguments
    // it names, which sit in the forwarded words.
    let text = unsafe { format_message(format, [a0, a1, a2, a3, a4, a5, a6, a7]) };
    report_message(level, text)
}

#[cfg(not(all(unix, not(all(target_vendor = "apple", target_arch = "aarch64")))))]
unsafe extern "C" fn cb_message(level: c_int, format: *const c_char) -> c_int {
    if format.is_null() {
        return LDPS_ERR;
    }
    // SAFETY: plugin-api.h requires a NUL-terminated format string.
    let text = unsafe { CStr::from_ptr(format) }.to_string_lossy().into_owned();
    report_message(level, text)
}

/// Print or record a plugin message by its level, as GNU ld does: an error
/// fails the link after the plugin returns, and a fatal message ends the
/// process at once, since a plugin that reports one does not expect to
/// continue (GCC's aborts, and LLVMgold carries on with an empty result).
fn report_message(level: c_int, text: String) -> c_int {
    match level {
        LDPL_FATAL => {
            eprintln!("bald: error: {text}");
            std::process::exit(1);
        }
        LDPL_ERROR => {
            if with_host_state(|host| host.errors.push(text.clone())).is_none() {
                eprintln!("bald: error: {text}");
            }
        }
        LDPL_WARNING => eprintln!("bald: warning: {text}"),
        _ => eprintln!("bald: {text}"),
    }
    LDPS_OK
}

#[cfg(all(test, unix))]
use bald_lto_input_fd::anon_fd;
#[cfg(unix)]
use bald_lto_input_fd::claim_fd;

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
    host: HostState,
    /// CStrings the transfer vector points into; kept alive for the plugin.
    _strings: Vec<CString>,
    /// Staging descriptors retained for plugins that reread claimed inputs.
    _fds: Vec<OwnedFd>,
    input_fd_policy: InputFdPolicy,
    section_policy: Option<Box<bald_lto_section_metadata::Policy>>,
    onload_complete: bool,
    cleanup_on_drop: bool,
    /// Claimed input views are stored as ABI pointers in `claims`; this ties
    /// those pointers to their real Rust owner without changing their layout.
    _input_lifetime: std::marker::PhantomData<&'link [u8]>,
    /// This link's turn with the plugin; released after teardown.
    _session: std::rc::Rc<std::sync::MutexGuard<'static, ()>>,
}

impl<'link> LtoPlugin<'link> {
    /// Prepare the process before creating plugin-owned temporary files.
    pub fn prepare_runtime() -> Result<()> {
        #[cfg(unix)]
        bald_dynamic_library::library::require_dynamic_runtime()?;
        Ok(())
    }

    fn invoke<R>(&mut self, invoke: impl FnOnce() -> R) -> R {
        let mut context = CallbackContext {
            claims: ptr::from_mut(&mut self.claims),
            added_inputs: ptr::from_mut(&mut self.added_inputs),
            hooks: ptr::from_mut(&mut self.hooks),
            host: ptr::from_mut(&mut self.host),
        };
        with_callback_context(&mut context, invoke)
    }

    /// Fail with the errors the plugin reported during its last call.
    fn check_errors(&mut self) -> Result<()> {
        let errors = std::mem::take(&mut self.host.errors);
        if errors.is_empty() {
            return Ok(());
        }
        bail!("{}", errors.join("\n"))
    }

    /// dlopen the plugin and run its onload with the transfer vector.
    #[cfg(unix)]
    pub fn load(
        path: &str,
        options: &[String],
        output_name: &str,
        output_type: c_int,
        input_fd_policy: InputFdPolicy,
        wrap: &[String],
        session: Option<std::rc::Rc<std::sync::MutexGuard<'static, ()>>>,
    ) -> Result<LtoPlugin<'link>> {
        if !ENABLED {
            bail!("this Bald was built without LTO support; reinstall with the default `lto` feature");
        }
        if bald_execution::embedded() {
            return Err(bald_error::unsupported(
                "GNU LTO plugins require an isolated linker process for embedded linking",
            ));
        }
        bald_memory_advice::process_heap::advise();
        Self::prepare_runtime()?;
        bald_lto_input_fd::raise_fd_limit(); // Claimed descriptors stay open.
        let session = session.unwrap_or_else(bald_dynamic_library::library::plugin_session);
        let original = CString::new(path)?;
        let copy = plugin_copy::resident_copy(path, &original)?;
        let cpath =
            copy.as_ref().map_or(Ok(original), |copy| CString::new(copy.path().as_os_str().as_encoded_bytes()))?;
        // SAFETY: `cpath` is a live NUL-terminated path; the successful handle
        // is immediately installed in `LtoPlugin` for teardown on every path.
        let dl = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW) };
        if dl.is_null() {
            bail!("cannot dlopen LTO plugin {path}");
        }
        let mut plugin = LtoPlugin {
            dl,
            claims: Claims::default(),
            added_inputs: AddedInputs::default(),
            hooks: Hooks::default(),
            host: HostState::default(),
            _strings: Vec::new(),
            _fds: Vec::new(),
            input_fd_policy,
            section_policy: bald_lto_section_metadata::Policy::from_options(
                path,
                options,
                output_type != bald_lto_abi::LDPO_REL,
            ),
            onload_complete: false,
            cleanup_on_drop: true,
            _input_lifetime: std::marker::PhantomData,
            _session: session,
        };
        // SAFETY: both the library and the NUL-terminated name are live.
        let onload = unsafe { libc::dlsym(dl, c"onload".as_ptr()) };
        if onload.is_null() {
            bail!("{path}: no onload entry point");
        }
        // SAFETY: the live plugin handle and LLVM's C ABI identify its options.
        let options = unsafe { bald_lld_lto_options::plugin::prepare(dl, options)? };
        let mut tv: Vec<LdPluginTv> = Vec::new();
        let push_val = |tv: &mut Vec<LdPluginTv>, tag, v: c_int| {
            tv.push(LdPluginTv { tag, value: v as usize });
        };
        let push_str = |tv: &mut Vec<LdPluginTv>, strings: &mut Vec<CString>, tag, s: &str| -> Result<()> {
            let c = CString::new(bald_input_file_name::restore(s.as_bytes()).as_ref())?;
            tv.push(LdPluginTv { tag, value: c.as_ptr() as usize });
            strings.push(c);
            Ok(())
        };

        push_val(&mut tv, LDPT_API_VERSION, 1);
        // Plugins parse options as the vector arrives and report bad ones
        // through the message callback (LLVMgold aborts while it has none),
        // so offer it first.
        tv.push(LdPluginTv { tag: LDPT_MESSAGE, value: cb_message as *const () as usize });
        push_val(&mut tv, LDPT_GNU_LD_VERSION, 23900);
        push_val(&mut tv, LDPT_LINKER_OUTPUT, output_type);
        push_str(&mut tv, &mut plugin._strings, LDPT_OUTPUT_NAME, output_name)?;
        for opt in options.as_ref().iter().filter(|s| {
            s.as_str() != bald_lto_section_metadata::ENABLE && !s.starts_with(bald_lto_section_metadata::ROOT)
        }) {
            push_str(&mut tv, &mut plugin._strings, LDPT_OPTION, opt)?;
        }
        for name in wrap {
            let name = CString::new(name.as_str())?;
            plugin.host.wrap_symbols.push(name.as_ptr());
            plugin._strings.push(name);
        }
        for (tag, callback) in [
            (LDPT_REGISTER_CLAIM_FILE_HOOK, cb_register_claim_file as *const ()),
            (LDPT_REGISTER_CLAIM_FILE_HOOK_V2, cb_register_claim_file_v2 as *const ()),
            (LDPT_REGISTER_ALL_SYMBOLS_READ_HOOK, cb_register_all_symbols_read as *const ()),
            (LDPT_REGISTER_CLEANUP_HOOK, cb_register_cleanup as *const ()),
            (LDPT_ADD_SYMBOLS, cb_add_symbols as *const ()),
            (LDPT_GET_SYMBOLS, cb_get_symbols::<false> as *const ()),
            (LDPT_GET_SYMBOLS_V2, cb_get_symbols::<false> as *const ()),
            (LDPT_GET_SYMBOLS_V3, cb_get_symbols::<true> as *const ()),
            (LDPT_ADD_INPUT_FILE, cb_add_input_file as *const ()),
            (LDPT_GET_INPUT_FILE, cb_get_input_file as *const ()),
            (LDPT_RELEASE_INPUT_FILE, cb_release_input_file as *const ()),
            (LDPT_ADD_INPUT_LIBRARY, cb_add_input_library as *const ()),
            (LDPT_SET_EXTRA_LIBRARY_PATH, cb_set_extra_library_path as *const ()),
            (LDPT_GET_VIEW, cb_get_view as *const ()),
            (LDPT_GET_WRAP_SYMBOLS, cb_get_wrap_symbols as *const ()),
        ] {
            tv.push(LdPluginTv { tag, value: callback as usize });
        }
        tv.push(LdPluginTv { tag: LDPT_NULL, value: 0 });

        // SAFETY: plugin-api.h defines the exported `onload` symbol with this
        // exact C signature. The null case was rejected above.
        let onload: unsafe extern "C" fn(*const LdPluginTv) -> c_int = unsafe { std::mem::transmute(onload) };
        let rc = plugin.invoke(|| {
            // SAFETY: the transfer vector is terminated by LDPT_NULL and its
            // strings and callbacks remain live throughout the synchronous call.
            unsafe { onload(tv.as_ptr()) }
        });
        plugin.check_errors()?;
        if rc != LDPS_OK {
            return Err(OnloadFailed { path: path.to_owned(), status: rc }.into());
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
        _wrap: &[String],
        _session: Option<std::rc::Rc<std::sync::MutexGuard<'static, ()>>>,
    ) -> Result<LtoPlugin<'link>> {
        let _ = input_fd_policy;
        bail!("GNU LTO plugin {path} is unavailable on Windows")
    }

    /// Offer one file to the plugin. Returns the claim handle if claimed.
    pub fn claim(&mut self, name: &str, data: &'link [u8]) -> Result<Option<usize>> {
        self.claim_with_used(name, data, true)
    }
    #[cfg(unix)]
    pub fn claim_with_used(&mut self, name: &str, data: &'link [u8], known_used: bool) -> Result<Option<usize>> {
        // Normal inputs already have exact standalone backing files. Reuse
        // them instead of copying every IR object into a memfd; the fallback
        // still supports non-file callers of this crate.
        let original = data;
        let data = if let Some(policy) = &mut self.section_policy { policy.prepare(data)? } else { data };
        let file_size = i64::try_from(data.len())
            .map_err(|_| anyhow::anyhow!("{name}: LTO input is too large for the plugin ABI"))?;
        let fd = claim_fd(name, data)?;
        let cfile_name = CString::new(bald_input_file_name::decode(name).as_ref())?;
        let idx = self.claims.syms.len();
        self.claims.syms.push(Vec::new());
        self.claims.comdat_keys.push(Vec::new());
        self.claims.views.push(data.as_ptr());
        self.claims.claiming = Some(idx);
        self.claims.zero_sized_common = false;
        // Publish backing metadata before a nested get_input_file callback.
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
        let claim = self.hooks.claim_file.ok_or_else(|| anyhow::anyhow!("LTO plugin registered no claim-file hook"))?;
        let v2 = self.hooks.claim_file_v2;
        let mut claimed: c_int = 0;
        let rc = self.invoke(|| {
            // SAFETY: the typed hook was registered by this live plugin; both
            // ABI records remain writable/live for the synchronous callback.
            unsafe { invoke_claim(claim, v2, &file, &mut claimed, known_used) }
        });
        self.claims.claiming = None;
        self.check_errors()?;
        if rc != LDPS_OK {
            self.claims.input_fds[idx] = -1;
            bail!("{name}: LTO plugin claim_file failed ({rc})");
        }
        // `claimed` is the plugin API's authoritative answer: LLVMgold claims
        // a bitcode module with no externally visible symbols without calling
        // add_symbols, and still rereads it during all_symbols_read.
        let is_claimed = claimed != 0;
        self.claims.known_used += usize::from(is_claimed && (known_used || v2.is_none()));
        if !known_used && v2.is_some() {
            self.claims.syms[idx].clear();
            self.claims.comdat_keys[idx].clear();
        }
        if is_claimed
            && self.claims.zero_sized_common
            && let Some(policy) = &mut self.section_policy
        {
            policy.complete_common_sizes(original, &mut self.claims.syms[idx])?;
        }
        let retain = is_claimed && matches!(self.input_fd_policy, InputFdPolicy::RetainThroughFinish);
        if retain {
            self._fds.push(fd);
        } else {
            // Prevent a later get_input_file callback from returning a stale
            // descriptor number after `fd` is dropped.
            self.claims.input_fds[idx] = -1;
        }
        Ok(is_claimed.then_some(idx))
    }

    #[cfg(windows)]
    pub fn claim_with_used(&mut self, name: &str, _data: &'link [u8], _used: bool) -> Result<Option<usize>> {
        let _ = self;
        bail!("GNU LTO input {name} is unavailable on Windows")
    }

    /// Move a claimed file's symbol summary into the linker-side resolver.
    /// `get_symbols` needs only the resolution vector, so no copy is kept.
    pub fn take_symbols(&mut self, handle: usize) -> Vec<PluginSym> {
        std::mem::take(&mut self.claims.syms[handle])
    }

    /// Sparse keys differing from their symbol name; other COMDATs use the name.
    pub fn comdat_keys(&self, handle: usize) -> &[(usize, Vec<u8>)] {
        &self.claims.comdat_keys[handle]
    }

    pub fn needs_section_policy(&self) -> bool {
        self.section_policy.as_ref().is_some_and(|p| p.needed)
    }
    pub fn set_section_roots(&mut self, roots: &[String]) {
        if let Some(policy) = &mut self.section_policy {
            policy.set_roots(roots);
        }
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
        let mut replacements = Vec::new();
        if let Some(policy) = &mut self.section_policy {
            for (handle, (view, &size)) in self.claims.views.iter_mut().zip(&self.claims.input_sizes).enumerate() {
                if by_handle[handle].is_empty() {
                    continue;
                }
                // SAFETY: claim retained this immutable view for the plugin lifetime.
                let original = unsafe { std::slice::from_raw_parts(*view, usize::try_from(size)?) };
                let patched = policy.codegen(original)?;
                if patched.len() == original.len() {
                    *view = patched.as_ptr();
                } else {
                    replacements.push((handle, patched.as_ptr(), patched.len()));
                }
            }
        }
        for (old, data, len) in replacements {
            let name = bald_input_file_name::encode(self.claims.input_names[old].as_bytes()).into_owned();
            // SAFETY: the policy retains immutable Arc buffers through plugin
            // cleanup. Claim may move the Arc vector, never these allocations.
            let data = unsafe { std::slice::from_raw_parts(data, len) };
            let handle =
                self.claim(&name, data)?.ok_or_else(|| anyhow::anyhow!("LLVM declined rebuilt section metadata"))?;
            anyhow::ensure!(
                self.claims.syms[handle].len() == by_handle[old].len(),
                "rebuilt section metadata changed symbol count"
            );
            by_handle.resize_with(self.claims.syms.len(), Vec::new);
            by_handle[handle] = std::mem::take(&mut by_handle[old]);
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
        self.check_errors()?;
        if rc != LDPS_OK {
            bail!("LTO plugin compilation failed ({rc})");
        }
        if self.added_inputs.files.is_empty() && self.claims.known_used != 0 {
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

        let cleanup = if run_cleanup && self.onload_complete { self.hooks.cleanup } else { None };
        let cleanup_rc = cleanup.map(|cleanup| {
            self.invoke(|| {
                // SAFETY: the typed hook belongs to the still-loaded plugin;
                // `invoke` installs the callback context it may use.
                unsafe { cleanup() }
            })
        });
        self.onload_complete = false;

        // The hooks point into the library about to be unloaded: a later
        // `claim` or `finish` must fail rather than call into unmapped code.
        self.hooks = Hooks::default();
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

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn registered_claim_hook(_file: *const LdPluginInputFile, _claimed: *mut c_int) -> c_int {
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
        let mut first_host = HostState::default();
        let mut second_host = HostState::default();
        let first_file = CString::new("first.o").unwrap();
        let second_file = CString::new("second.o").unwrap();
        let mut first_context = CallbackContext {
            claims: ptr::from_mut(&mut first_claims),
            added_inputs: ptr::from_mut(&mut first_added_inputs),
            hooks: ptr::from_mut(&mut first_hooks),
            host: ptr::from_mut(&mut first_host),
        };
        let mut second_context = CallbackContext {
            claims: ptr::from_mut(&mut second_claims),
            added_inputs: ptr::from_mut(&mut second_added_inputs),
            hooks: ptr::from_mut(&mut second_hooks),
            host: ptr::from_mut(&mut second_host),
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

        assert_eq!(first_hooks.claim_file.map(|hook| hook as usize), Some(registered_claim_hook as *const () as usize));
        assert!(first_hooks.cleanup.is_none());
        assert!(second_hooks.claim_file.is_none());
        assert_eq!(second_hooks.cleanup.map(|hook| hook as usize), Some(registered_cleanup_hook as *const () as usize));
        assert_eq!(first_added_inputs.files, [PathBuf::from("first.o"), PathBuf::from("first.o")]);
        assert_eq!(second_added_inputs.files, [PathBuf::from("second.o")]);
        assert_eq!(add_input_file(&first_file), LDPS_ERR);
    }

    #[test]
    #[cfg(unix)]
    fn staging_descriptor_is_close_on_exec() {
        let fd = anon_fd().expect("create LTO staging descriptor");
        // SAFETY: `fd` is a live descriptor and F_GETFD has no pointer args.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "F_GETFD failed: {}", std::io::Error::last_os_error());
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
}
