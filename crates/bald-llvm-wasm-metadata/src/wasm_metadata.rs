//! Optional version-matched reader for the Wasm driver's resolution fields.
//! Older packages retain the libLTO metadata path. No LLVM handles cross this
//! boundary, and neither reader nor session is made Send/Sync.
use anyhow::{ensure, Result};
use bald_dynamic_library::library::{self, DynamicLibrary};
use bald_llvm_lto_types::ModuleMetadata;
use std::{
    borrow::Cow,
    ffi::{c_char, c_void, CStr},
    path::Path,
};

pub type Metadata<'a> = ModuleMetadata<Cow<'a, [u8]>>;

type Emit = unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize, u32);
type Read = unsafe extern "C" fn(*const c_char, usize, *mut c_void, Emit) -> u32;
type RuntimeLibcalls = unsafe extern "C" fn(*const c_char, usize, *mut c_void, Emit);
#[repr(C)]
struct InputBytes {
    data: *const c_char,
    size: usize,
}
type RuntimeLibcallsFor =
    unsafe extern "C" fn(*const c_char, usize, *const InputBytes, usize, *mut c_void, Emit);
type RunConfigured = unsafe extern "C" fn(
    *const c_char,
    usize,
    *const InputBytes,
    usize,
    *mut c_void,
    unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize),
) -> u32;

pub struct Reader {
    _library: DynamicLibrary,
    read: Read,
    runtime_libcalls: Option<RuntimeLibcalls>,
    runtime_libcalls_for: Option<RuntimeLibcallsFor>,
    ordered: Option<Read>,
    run_configured: Option<RunConfigured>,
}

impl Reader {
    pub fn has_runtime_libcalls(&self) -> bool {
        self.runtime_libcalls.is_some()
    }
    pub fn has_input_runtime_libcalls(&self) -> bool {
        self.runtime_libcalls_for.is_some()
    }
    pub fn has_ordered_symbols(&self) -> bool {
        self.ordered.is_some()
    }

    pub fn open(path: &Path, llvm_version: &str) -> Result<Self> {
        let library = DynamicLibrary::open(path)?;
        type Version = unsafe extern "C" fn() -> *const c_char;
        let version = library::symbol!(&library, "bald_wasm_metadata_version_v1", Version);
        // SAFETY: this versioned ABI returns a static NUL-terminated string
        // owned by the live library. Check null before reading it.
        let version = unsafe { version() };
        ensure!(!version.is_null(), "null Wasm metadata reader version");
        let version = unsafe { CStr::from_ptr(version) }.to_str()?;
        ensure!(
            llvm_version == format!("LLVM version {version}"),
            "Wasm metadata reader LLVM {version} does not match libLTO ({llvm_version})"
        );
        let read = library::symbol!(&library, "bald_wasm_metadata_v1", Read);
        // SAFETY: lookup uses a terminated name and the library remains owned
        // by Reader. This optional, versioned extension has the exact ABI above.
        let runtime_libcalls = unsafe {
            let symbol = library.symbol(c"bald_wasm_runtime_libcalls_v1".as_ptr());
            (!symbol.is_null()).then(|| std::mem::transmute::<*mut c_void, RuntimeLibcalls>(symbol))
        };
        // SAFETY: same callback ABI with an explicit InputFile symbol-order
        // guarantee. The library remains owned throughout each call.
        let ordered = unsafe {
            let symbol = library.symbol(c"bald_wasm_metadata_ordered_v1".as_ptr());
            (!symbol.is_null()).then(|| std::mem::transmute::<*mut c_void, Read>(symbol))
        };
        // SAFETY: optional synchronous borrowed-byte API with the ABI above.
        let runtime_libcalls_for = unsafe {
            let symbol = library.symbol(c"bald_wasm_runtime_libcalls_for_v1".as_ptr());
            (!symbol.is_null())
                .then(|| std::mem::transmute::<*mut c_void, RuntimeLibcallsFor>(symbol))
        };
        // SAFETY: optional synchronous ABI; the owning library remains live.
        let run_configured = unsafe {
            let symbol = library.symbol(c"bald_lto_run_configured_v3".as_ptr());
            (!symbol.is_null()).then(|| std::mem::transmute::<*mut c_void, RunConfigured>(symbol))
        };
        Ok(Self {
            _library: library,
            read,
            runtime_libcalls,
            runtime_libcalls_for,
            ordered,
            run_configured,
        })
    }

    /// The caller must configure this same LLVM through Session before use.
    pub fn run_configured(
        &self,
        request: &[u8],
        modules: &[bald_llvm_lto_types::Module<'_>],
    ) -> Result<Vec<Vec<u8>>> {
        let run = self
            .run_configured
            .expect("checked embedded worker capability");
        #[derive(Default)]
        struct Output {
            objects: Vec<Vec<u8>>,
            error: Vec<u8>,
        }
        unsafe extern "C" fn emit(
            context: *mut c_void,
            kind: u32,
            data: *const c_char,
            len: usize,
        ) {
            // SAFETY: synchronous callback with a unique live Vec and readable
            // diagnostic bytes owned by LLVM for the duration of this call.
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
                    .extend_from_slice(b"invalid embedded worker callback kind"),
            }
        }
        let mut output = Output::default();
        let inputs: Vec<_> = modules
            .iter()
            .map(|m| InputBytes {
                data: m.bytes.as_ptr().cast(),
                size: m.bytes.len(),
            })
            .collect();
        // SAFETY: request, callback context and the library outlive the call;
        // compiler objects are destroyed or made unreachable before it returns
        // (the latter only with the explicit one-shot process lifetime option).
        let status = unsafe {
            run(
                request.as_ptr().cast(),
                request.len(),
                inputs.as_ptr(),
                inputs.len(),
                (&mut output as *mut Output).cast(),
                emit,
            )
        };
        ensure!(
            status == 0 && output.error.is_empty(),
            "LLVM worker failed: {}",
            String::from_utf8_lossy(&output.error)
        );
        Ok(output.objects)
    }

    pub fn can_run_configured(&self) -> bool {
        self.run_configured.is_some()
    }

    /// Older readers leave the existing post-codegen extraction path in charge.
    pub fn runtime_libcalls(&self, triple: &[u8], inputs: &[&[u8]]) -> Result<Vec<String>> {
        let Some(read) = self.runtime_libcalls else {
            return Ok(Vec::new());
        };
        unsafe extern "C" fn emit(
            context: *mut c_void,
            _kind: u32,
            data: *const c_char,
            len: usize,
            _flags: u32,
        ) {
            // SAFETY: synchronous callback with a unique live output pointer;
            // LLVM supplies a readable symbol name for the callback's duration.
            let output = unsafe { &mut *context.cast::<Vec<Vec<u8>>>() };
            let bytes = if len == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) }
            };
            output.push(bytes.to_vec());
        }
        let mut output = Vec::<Vec<u8>>::new();
        // SAFETY: all pointers and the owning library remain live during read.
        unsafe {
            let context = (&mut output as *mut Vec<Vec<u8>>).cast();
            if let Some(read) = self.runtime_libcalls_for.filter(|_| !inputs.is_empty()) {
                let inputs: Vec<_> = inputs
                    .iter()
                    .map(|bytes| InputBytes {
                        data: bytes.as_ptr().cast(),
                        size: bytes.len(),
                    })
                    .collect();
                read(
                    triple.as_ptr().cast(),
                    triple.len(),
                    inputs.as_ptr(),
                    inputs.len(),
                    context,
                    emit,
                );
            } else {
                read(triple.as_ptr().cast(), triple.len(), context, emit);
            }
        }
        output
            .into_iter()
            .map(|name| Ok(String::from_utf8(name)?))
            .collect()
    }

    /// None requests the legacy reader for an absent or mismatched symbol table.
    pub fn read<'a>(&self, bytes: &'a [u8]) -> Result<Option<Metadata<'a>>> {
        read_metadata(
            self.ordered.unwrap_or(self.read),
            bytes,
            self.ordered.is_some(),
        )
    }
}

fn borrow_name<'a>(input: &'a [u8], bytes: &[u8]) -> Cow<'a, [u8]> {
    // Reconstruct the view from the original input, preserving its provenance
    // and lifetime. Callback strings outside that mapping remain owned: an
    // older reader is allowed to use temporary or upgraded string storage.
    let borrowed = (bytes.as_ptr() as usize)
        .checked_sub(input.as_ptr() as usize)
        .and_then(|start| input.get(start..start.checked_add(bytes.len())?));
    borrowed.map_or_else(|| Cow::Owned(bytes.to_vec()), Cow::Borrowed)
}

fn read_metadata(read: Read, bytes: &[u8], ordered: bool) -> Result<Option<Metadata<'_>>> {
    struct Output<'a> {
        metadata: Metadata<'a>,
        input: &'a [u8],
        error: Vec<u8>,
    }
    unsafe extern "C" fn emit(
        context: *mut c_void,
        kind: u32,
        data: *const c_char,
        len: usize,
        flags: u32,
    ) {
        // SAFETY: read passes a unique Output pointer to a synchronous ABI;
        // each callback supplies a live string for its duration only.
        let output = unsafe { &mut *context.cast::<Output<'_>>() };
        let data = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) }
        };
        match kind {
            0 => output.metadata.triple = data.to_vec(),
            1 => output
                .metadata
                .symbols
                .push((borrow_name(output.input, data), flags)),
            2 => output.error.extend_from_slice(data),
            _ => output
                .error
                .extend_from_slice(b"invalid metadata callback kind"),
        }
    }
    let mut output = Output {
        input: bytes,
        metadata: ModuleMetadata {
            worker_symbols_ordered: ordered,
            triple: vec![],
            linker_options: vec![],
            symbols: vec![],
        },
        error: vec![],
    };
    // SAFETY: library, input and output remain live throughout the call.
    let status = unsafe {
        read(
            bytes.as_ptr().cast(),
            bytes.len(),
            (&mut output as *mut Output).cast(),
            emit,
        )
    };
    if status == 2 && output.error.is_empty() {
        return Ok(None);
    }
    ensure!(
        status == 1 && output.error.is_empty(),
        "LLVM could not read Wasm metadata: {}",
        String::from_utf8_lossy(&output.error)
    );
    ensure!(
        !output.metadata.triple.is_empty(),
        "missing Wasm metadata target triple"
    );
    Ok(Some(output.metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_views_borrow_only_complete_input_ranges() {
        let input = b"prefix-symbol-suffix";
        assert!(matches!(
            borrow_name(input, &input[7..13]),
            Cow::Borrowed(b"symbol")
        ));
        let external = b"outside".to_vec();
        assert!(matches!(borrow_name(input, &external), Cow::Owned(_)));
        assert_eq!(borrow_name(input, &external), b"outside".as_slice());
        // Even an overlapping slice must be copied if its tail is outside the
        // retained input. The callback view itself is still readable here.
        assert!(matches!(
            borrow_name(&input[..10], &input[7..13]),
            Cow::Owned(_)
        ));
        assert!(matches!(borrow_name(input, &input[..0]), Cow::Borrowed([])));
    }

    #[test]
    fn temporary_callback_names_are_owned_after_reader_returns() {
        unsafe extern "C" fn read(
            input: *const c_char,
            len: usize,
            context: *mut c_void,
            emit: Emit,
        ) -> u32 {
            let temporary = b"temporary".to_vec();
            // SAFETY: the supplied callback/context are live for this call;
            // static, temporary and caller-owned slices all remain readable.
            unsafe {
                emit(context, 0, b"wasm32".as_ptr().cast(), 6, 0);
                emit(
                    context,
                    1,
                    temporary.as_ptr().cast(),
                    temporary.len(),
                    0x100,
                );
                emit(context, 1, input, len, 0x100);
            }
            1
        }
        let input = b"borrowed".to_vec();
        let metadata = read_metadata(read, &input, true).unwrap().unwrap();
        assert!(matches!(&metadata.symbols[0].0, Cow::Owned(name) if name == b"temporary"));
        assert!(matches!(&metadata.symbols[1].0, Cow::Borrowed(name) if *name == input.as_slice()));
    }
}
