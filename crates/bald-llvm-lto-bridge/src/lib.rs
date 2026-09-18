//! Synchronous C interface to the matching LLVM shared helper.
use anyhow::{Context, Result, ensure};
use bald_dynamic_library::library::{self, DynamicLibrary};
use bald_llvm_lto_types::Module;
use std::{
    ffi::{CStr, c_char, c_void},
    path::{Path, PathBuf},
};

#[repr(C)]
struct Bytes {
    data: *const c_char,
    size: usize,
}
impl From<&[u8]> for Bytes {
    fn from(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr().cast(),
            size: bytes.len(),
        }
    }
}
pub struct Probe<'a> {
    pub module: usize,
    pub bytes: &'a [u8],
}
pub type Select<'a> = dyn FnMut(&[Probe<'_>]) -> Result<Vec<(usize, Vec<u8>)>> + 'a;
#[repr(C)]
struct ProbeBytes {
    module: usize,
    bytes: Bytes,
}
type Reject = unsafe extern "C" fn(*mut c_void, usize, *const c_char, usize);
type SelectFn =
    unsafe extern "C" fn(*mut c_void, *const ProbeBytes, usize, *mut c_void, Reject) -> u32;
type Emit = unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize);
type Run = unsafe extern "C" fn(
    *const c_char,
    usize,
    *const Bytes,
    usize,
    *mut c_void,
    Emit,
    Option<SelectFn>,
) -> u32;
type Full = unsafe extern "C" fn(
    u32,
    u32,
    bool,
    *const Bytes,
    usize,
    *const Bytes,
    usize,
    *mut c_void,
    Emit,
) -> u32;

pub struct Compiler {
    _library: DynamicLibrary,
    path: PathBuf,
    run: Run,
    full: Full,
}
impl Compiler {
    pub fn open(path: &Path, version: &str) -> Result<Self> {
        let library = DynamicLibrary::open(path)?;
        type Version = unsafe extern "C" fn() -> *const c_char;
        let get = library::symbol!(&library, "bald_lto_version", Version);
        // SAFETY: this ABI returns a static C string owned by the live library.
        let actual = unsafe { get() };
        ensure!(!actual.is_null(), "null LLVM helper version");
        let actual = unsafe { CStr::from_ptr(actual) }.to_str()?;
        ensure!(
            version == format!("LLVM version {actual}"),
            "LLVM helper {actual} does not match libLTO ({version})"
        );
        Ok(Self {
            run: library::symbol!(&library, "bald_lto_run_configured", Run),
            full: library::symbol!(&library, "bald_lto_full", Full),
            _library: library,
            path: path.to_owned(),
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// LLVM must already be configured through the same Session/libLTO runtime.
    pub fn run(&self, request: &[u8], modules: &[Module<'_>]) -> Result<Vec<Vec<u8>>> {
        self.run_selected(request, modules, None)
    }
    pub fn run_selected<'a>(
        &self,
        request: &[u8],
        modules: &[Module<'_>],
        select: Option<&'a mut Select<'a>>,
    ) -> Result<Vec<Vec<u8>>> {
        let inputs: Vec<_> = modules.iter().map(|m| Bytes::from(m.bytes)).collect();
        let mut output = Output {
            select,
            ..Output::default()
        };
        // SAFETY: all borrowed buffers and callback state outlive this synchronous call.
        let status = unsafe {
            (self.run)(
                request.as_ptr().cast(),
                request.len(),
                inputs.as_ptr(),
                inputs.len(),
                (&mut output as *mut Output).cast(),
                emit,
                Some(select_groups),
            )
        };
        output.finish(status)
    }
    /// Fresh legacy full-LTO generator, with settings applied on every call.
    pub fn full(
        &self,
        modules: &[&[u8]],
        preserve: &[&[u8]],
        model: u32,
        opt: u32,
        disable_verify: bool,
    ) -> Result<Vec<u8>> {
        let inputs: Vec<_> = modules.iter().map(|m| Bytes::from(*m)).collect();
        let names: Vec<_> = preserve.iter().map(|m| Bytes::from(*m)).collect();
        let mut output = Output::default();
        // SAFETY: the library and every buffer remain live through the callback and return.
        let status = unsafe {
            (self.full)(
                model,
                opt,
                disable_verify,
                inputs.as_ptr(),
                inputs.len(),
                names.as_ptr(),
                names.len(),
                (&mut output as *mut Output).cast(),
                emit,
            )
        };
        let mut objects = output.finish(status)?;
        ensure!(objects.len() == 1, "full LTO must produce one object");
        objects.pop().context("missing full LTO object")
    }
}
#[derive(Default)]
struct Output<'a> {
    select: Option<&'a mut Select<'a>>,
    objects: Vec<Vec<u8>>,
    error: Vec<u8>,
}
unsafe extern "C" fn emit(context: *mut c_void, kind: u32, data: *const c_char, len: usize) {
    // SAFETY: C++ calls synchronously with a unique Output and readable bytes.
    let output = unsafe { &mut *context.cast::<Output>() };
    let bytes = if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.cast(), len) }
    };
    match kind {
        0 => output.objects.push(bytes.to_vec()),
        1 => output.error.extend_from_slice(bytes),
        _ => output
            .error
            .extend_from_slice(b"invalid LLVM callback kind"),
    }
}
impl Output<'_> {
    fn finish(self, status: u32) -> Result<Vec<Vec<u8>>> {
        ensure!(
            status == 0 && self.error.is_empty(),
            "LLVM helper failed: {}",
            String::from_utf8_lossy(&self.error)
        );
        Ok(self.objects)
    }
}

unsafe extern "C" fn select_groups(
    context: *mut c_void,
    objects: *const ProbeBytes,
    count: usize,
    sink: *mut c_void,
    reject: Reject,
) -> u32 {
    // SAFETY: the helper retains every probe buffer for this synchronous callback.
    let output = unsafe { &mut *context.cast::<Output>() };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        let select = output
            .select
            .as_mut()
            .context("native COMDAT selection requires the object-format selector")?;
        let objects = if count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(objects, count) }
        };
        let probes: Vec<_> = objects
            .iter()
            .map(|o| Probe {
                module: o.module,
                bytes: unsafe { std::slice::from_raw_parts(o.bytes.data.cast(), o.bytes.size) },
            })
            .collect();
        for (module, key) in select(&probes)? {
            unsafe { reject(sink, module, key.as_ptr().cast(), key.len()) };
        }
        Ok(())
    }));
    match result {
        Ok(Ok(())) => 0,
        other => {
            let message = match other {
                Ok(Err(e)) => format!("{e:#}"),
                _ => "COMDAT selector panicked".into(),
            };
            output.error.extend_from_slice(message.as_bytes());
            1
        }
    }
}
