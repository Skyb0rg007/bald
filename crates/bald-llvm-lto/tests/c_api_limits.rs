//! Characterize the C interfaces before replacing C++ helper operations.
use bald_dynamic_library::{library::DynamicLibrary, symbol};
use bald_llvm_lto::Session;
use bald_llvm_wasm_metadata::wasm_metadata::Reader;
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    path::PathBuf,
    process::Command,
};

fn env_path(name: &str) -> PathBuf {
    std::env::var_os(name).expect(name).into()
}

#[test]
#[ignore = "API audit: requires BALD_TEST_LTO_LIBRARY and matching BALD_TEST_CLANG"]
fn c_bitcode_writer_does_not_preserve_a_thinlto_summary() -> anyhow::Result<()> {
    let session = Session::open(&env_path("BALD_TEST_LTO_LIBRARY")).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("answer.c");
    let bitcode = source.with_extension("bc");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    let output = Command::new(env_path("BALD_TEST_CLANG"))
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
    let lto = DynamicLibrary::open(&env_path("BALD_TEST_LTO_LIBRARY")).unwrap();
    type Handle = *mut c_void;
    let context_create = symbol!(&core, "LLVMContextCreate", unsafe extern "C" fn() -> Handle);
    let context_dispose = symbol!(&core, "LLVMContextDispose", unsafe extern "C" fn(Handle));
    let memory = symbol!(
        &core,
        "LLVMCreateMemoryBufferWithMemoryRangeCopy",
        unsafe extern "C" fn(*const u8, usize, *const c_char) -> Handle
    );
    let parse = symbol!(
        &core,
        "LLVMParseBitcodeInContext2",
        unsafe extern "C" fn(Handle, Handle, *mut Handle) -> c_int
    );
    let write = symbol!(
        &core,
        "LLVMWriteBitcodeToMemoryBuffer",
        unsafe extern "C" fn(Handle) -> Handle
    );
    let start = symbol!(
        &core,
        "LLVMGetBufferStart",
        unsafe extern "C" fn(Handle) -> *const u8
    );
    let size = symbol!(
        &core,
        "LLVMGetBufferSize",
        unsafe extern "C" fn(Handle) -> usize
    );
    let dispose_module = symbol!(&core, "LLVMDisposeModule", unsafe extern "C" fn(Handle));
    let dispose_buffer = symbol!(
        &core,
        "LLVMDisposeMemoryBuffer",
        unsafe extern "C" fn(Handle)
    );
    let module = symbol!(
        &lto,
        "lto_module_create_in_local_context",
        unsafe extern "C" fn(*const u8, usize, *const c_char) -> Handle
    );
    let thin = symbol!(
        &lto,
        "lto_module_is_thinlto",
        unsafe extern "C" fn(Handle) -> bool
    );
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
        assert!(
            !thin(roundtrip),
            "revisit the C++ summary-writing requirement"
        );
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
#[ignore = "API audit: requires matching BALD_TEST_LTO_LIBRARY and BALD_TEST_LTO_ADAPTER"]
fn runtime_symbol_c_api_is_not_a_target_aware_replacement() -> anyhow::Result<()> {
    let session = Session::open(&env_path("BALD_TEST_LTO_LIBRARY")).unwrap();
    let reader = Reader::open(&env_path("BALD_TEST_LTO_ADAPTER"), session.runtime()).unwrap();
    let target = reader
        .runtime_libcalls(b"wasm32-unknown-emscripten", &[])
        .unwrap();
    assert!(target.iter().any(|name| name == "memcpy"));
    let _operation = bald_llvm_lto_core::runtime::operation().unwrap();
    let lto = DynamicLibrary::open(&env_path("BALD_TEST_LTO_LIBRARY")).unwrap();
    let create = symbol!(
        &lto,
        "lto_codegen_create",
        unsafe extern "C" fn() -> *mut c_void
    );
    let dispose = symbol!(
        &lto,
        "lto_codegen_dispose",
        unsafe extern "C" fn(*mut c_void)
    );
    let list = symbol!(
        &lto,
        "lto_runtime_lib_symbols_list",
        unsafe extern "C" fn(*mut usize) -> *const *const c_char
    );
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
    let version = session.runtime().version();
    eprintln!(
        "{version}: C API {} names, Wasm-specific helper {}",
        public.len(),
        target.len()
    );
    if version.starts_with("LLVM version 18.") {
        assert_eq!(public, target);
    } else if version.starts_with("LLVM version 22.") {
        // LLVM 22 initializes this C list with an unknown Triple, whose
        // available-libcall set is empty. Its C++ query accepts the real target.
        assert!(public.is_empty(), "revisit the target-aware C++ query");
        assert!(!target.is_empty());
    } else {
        panic!("characterize {version} before applying this audit's conclusions");
    }
    Ok(())
}
