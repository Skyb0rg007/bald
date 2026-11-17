//! Characterize the C interfaces before replacing C++ helper operations.
use bald_dynamic_library::{library::DynamicLibrary, symbol};
use bald_llvm_lto::Session;
use bald_llvm_wasm_metadata::wasm_metadata::Reader;
use bald_test_support_lto::audit::Toolchain;
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    process::Command,
};

#[test]
fn c_bitcode_writer_does_not_preserve_a_thinlto_summary() -> anyhow::Result<()> {
    let Some(toolchain) = Toolchain::discover() else {
        return Ok(());
    };
    let session = Session::open(&toolchain.library).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("answer.c");
    let bitcode = source.with_extension("bc");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    let output = Command::new(&toolchain.clang)
        .args(["--target=x86_64-pc-windows-msvc", "-flto=thin", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&bitcode)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let bytes = std::fs::read(bitcode).unwrap();
    let _operation = bald_llvm_lto_core::runtime::operation().unwrap();
    let core = DynamicLibrary::open(session.runtime().image()).unwrap();
    let lto = DynamicLibrary::open(&toolchain.library).unwrap();
    type Handle = *mut c_void;
    let context_create = symbol!(&core, "LLVMContextCreate", unsafe extern "C" fn() -> Handle);
    let context_dispose = symbol!(&core, "LLVMContextDispose", unsafe extern "C" fn(Handle));
    let memory = symbol!(
        &core,
        "LLVMCreateMemoryBufferWithMemoryRangeCopy",
        unsafe extern "C" fn(*const u8, usize, *const c_char) -> Handle
    );
    let parse =
        symbol!(&core, "LLVMParseBitcodeInContext2", unsafe extern "C" fn(Handle, Handle, *mut Handle) -> c_int);
    let write = symbol!(&core, "LLVMWriteBitcodeToMemoryBuffer", unsafe extern "C" fn(Handle) -> Handle);
    let start = symbol!(&core, "LLVMGetBufferStart", unsafe extern "C" fn(Handle) -> *const u8);
    let size = symbol!(&core, "LLVMGetBufferSize", unsafe extern "C" fn(Handle) -> usize);
    let dispose_module = symbol!(&core, "LLVMDisposeModule", unsafe extern "C" fn(Handle));
    let dispose_buffer = symbol!(&core, "LLVMDisposeMemoryBuffer", unsafe extern "C" fn(Handle));
    let module = symbol!(
        &lto,
        "lto_module_create_in_local_context",
        unsafe extern "C" fn(*const u8, usize, *const c_char) -> Handle
    );
    let thin = symbol!(&lto, "lto_module_is_thinlto", unsafe extern "C" fn(Handle) -> bool);
    let dispose = symbol!(&lto, "lto_module_dispose", unsafe extern "C" fn(Handle));
    // SAFETY: these are the public llvm-c signatures. Every handle is created
    // by this live runtime, used synchronously, and disposed before its owner.
    unsafe {
        let context = context_create();
        let buffer = memory(bytes.as_ptr(), bytes.len(), c"answer.bc".as_ptr());
        assert!(!context.is_null() && !buffer.is_null());
        let mut parsed = std::ptr::null_mut();
        assert_eq!(parse(context, buffer, &mut parsed), 0);
        let rewritten = write(parsed);
        assert!(!rewritten.is_null());
        let original = module(bytes.as_ptr(), bytes.len(), c"original".as_ptr());
        let roundtrip = module(start(rewritten), size(rewritten), c"roundtrip".as_ptr());
        assert!(!original.is_null() && !roundtrip.is_null());
        assert!(thin(original));
        assert!(!thin(roundtrip), "revisit the C++ summary-writing requirement");
        dispose(roundtrip);
        dispose(original);
        dispose_buffer(rewritten);
        dispose_module(parsed);
        dispose_buffer(buffer);
        context_dispose(context);
    }
    Ok(())
}

#[test]
fn runtime_symbol_c_api_is_not_a_target_aware_replacement() -> anyhow::Result<()> {
    let Some(toolchain) = Toolchain::discover() else {
        return Ok(());
    };
    let session = Session::open(&toolchain.library).unwrap();
    let reader = Reader::open(&toolchain.helper, session.runtime()).unwrap();
    let target = reader.runtime_libcalls(b"wasm32-unknown-emscripten", &[]).unwrap();
    assert!(target.iter().any(|name| name == "memcpy"));
    // The C entry point has no triple argument. Compare its behavior with
    // this SDK's own unknown-target query rather than naming LLVM releases.
    let mut unspecified = reader.runtime_libcalls(b"unknown-unknown-unknown", &[])?;
    let copied = session.runtime_libcalls()?;
    if session
        .runtime()
        .version()
        .strip_prefix("LLVM version ")
        .is_some_and(|version| version.split('.').next() == Some("19"))
    {
        // This release's public C wrapper returns a freed SmallVector buffer.
        // The target-aware helper above owns its copy and remains usable.
        assert!(copied.is_none(), "LLVM 19's dangling C symbol list must never be consumed");
        return Ok(());
    }
    let mut copied = copied.unwrap_or_default();
    copied.sort();
    let _operation = bald_llvm_lto_core::runtime::operation().unwrap();
    let lto = DynamicLibrary::open(&toolchain.library).unwrap();
    let create = symbol!(&lto, "lto_codegen_create", unsafe extern "C" fn() -> *mut c_void);
    let dispose = symbol!(&lto, "lto_codegen_dispose", unsafe extern "C" fn(*mut c_void));
    let list = symbol!(&lto, "lto_runtime_lib_symbols_list", unsafe extern "C" fn(*mut usize) -> *const *const c_char);
    // SAFETY: initialize libLTO before its list query; returned strings remain
    // owned by this runtime. Copy them while the library is live.
    let mut public = unsafe {
        let generator = create();
        assert!(!generator.is_null());
        let mut count = 0;
        let data = list(&mut count);
        assert!(count == 0 || !data.is_null());
        let mut names = Vec::new();
        for i in 0..count {
            let name = *data.add(i);
            if !name.is_null() && *name != 0 {
                names.push(CStr::from_ptr(name).to_str().unwrap().to_owned());
            }
        }
        dispose(generator);
        names
    };
    let mut target = target;
    public.sort();
    target.sort();
    unspecified.sort();
    assert_eq!(copied, public.iter().map(|name| name.as_bytes().to_vec()).collect::<Vec<_>>());
    let version = session.runtime().version();
    eprintln!("{version}: C API {} names, Wasm-specific helper {}", public.len(), target.len());
    assert_eq!(public, unspecified, "C API's unspecified-target query changed");
    Ok(())
}
