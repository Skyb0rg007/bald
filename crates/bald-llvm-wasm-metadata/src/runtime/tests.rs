use super::*;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_bitcode::bitcode_with_symtab;
use std::cell::Cell;
fn names() -> Vec<String> {
    [
        "sin", "sinf", "sinl", "cos", "cosf", "memcpy", "memmove", "memset", "fma", "fmaf", "fmuladd", "__divti3",
        "unknownf",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
fn id(name: &[u8]) -> u32 {
    match name {
        b"llvm.sin" | b"llvm.sin.f64" => 1,
        b"llvm.cos" | b"llvm.cos.f32" => 2,
        b"llvm.memcpy" => 3,
        b"llvm.memmove" => 4,
        b"llvm.memset" => 5,
        b"llvm.fma" => 6,
        b"llvm.fmuladd" => 7,
        _ => 0,
    }
}
#[test]
fn filters_unused_intrinsics_but_keeps_generated_and_unknown_helpers() {
    let result = select(names(), Some(&[b"llvm.sin.f64".to_vec()]), id);
    assert_eq!(result, names().into_iter().filter(|s| !s.starts_with("cos")).collect::<Vec<_>>());
    let result = select(names(), Some(&[]), id);
    assert_eq!(
        result,
        names().into_iter().filter(|s| !s.starts_with("sin") && !s.starts_with("cos")).collect::<Vec<_>>()
    );
}
#[test]
fn no_inputs_and_constrained_math_keep_the_complete_list() {
    assert_eq!(select(names(), None, |_| panic!("no lookup needed")), names());
    assert_eq!(
        select(names(), Some(&[b"llvm.experimental.constrained.sqrt.f64".to_vec()]), |_| panic!("no lookup needed")),
        names()
    );
}
unsafe extern "C" fn libcalls(_: *const c_char, _: usize, context: *mut c_void, emit: Emit) {
    // LLVM 18 includes empty runtime table entries.
    unsafe { emit(context, 1, std::ptr::null(), 0, 0) };
    for name in names() {
        unsafe { emit(context, 1, name.as_ptr().cast(), name.len(), 0) };
    }
}
thread_local! { static RECONSTRUCTIONS: Cell<usize> = const { Cell::new(0) }; }
unsafe extern "C" fn bitcode(_: *const c_char, _: usize, context: *mut c_void, emit: Emit) -> u32 {
    RECONSTRUCTIONS.with(|count| count.set(count.get() + 1));
    let name = b"llvm.sin.f64";
    unsafe { emit(context, 1, name.as_ptr().cast(), name.len(), 0) };
    1
}
unsafe extern "C" fn intrinsic(data: *const c_char, size: usize) -> u32 {
    id(unsafe { std::slice::from_raw_parts(data.cast(), size) })
}
#[test]
fn rust_names_combine_inputs_and_preserve_conservative_errors() {
    let runtime = Runtime { bitcode_comdats: bitcode, libcalls, bitcode_symbols: bitcode, intrinsic };
    let producer = b"LLVM";
    let sin = runtime_input(b"llvm.sin.f64", producer);
    let cos = runtime_input(b"llvm.cos.f32", producer);
    let ordinary = runtime_input(b"ordinary", producer);
    let run = |inputs: &[&[u8]]| runtime.symbols(b"unknown-unknown-unknown", inputs, producer).unwrap();
    RECONSTRUCTIONS.with(|count| count.set(0));
    assert_eq!(run(&[]), names());
    assert_eq!(run(&[&sin, &cos]), names());
    assert_eq!(run(&[&sin, b"bad"]), names());
    assert_eq!(run(&[b"bad", &sin]), names());
    assert_eq!(run(&[&sin]), select(names(), Some(&[b"llvm.sin.f64".to_vec()]), id));
    assert_eq!(run(&[&ordinary]), select(names(), Some(&[]), id));
    let constrained = runtime_input(b"llvm.experimental.constrained.sqrt.f64", producer);
    assert_eq!(run(&[&constrained]), names());
    RECONSTRUCTIONS.with(|count| assert_eq!(count.get(), 0));
    let old = runtime_input(b"old_intrinsic", b"older LLVM");
    assert_eq!(run(&[&old]), run(&[&sin]));
    // Valid bitcode with no serialized table also uses LLVM reconstruction.
    assert_eq!(run(&[b"BC\xc0\xde"]), run(&[&sin]));
    RECONSTRUCTIONS.with(|count| assert_eq!(count.get(), 2));
}

#[test]
fn failed_llvm_reconstruction_keeps_all_runtime_candidates() {
    unsafe extern "C" fn fail(_: *const c_char, _: usize, _: *mut c_void, _: Emit) -> u32 {
        0
    }
    let runtime = Runtime { bitcode_comdats: bitcode, libcalls, bitcode_symbols: fail, intrinsic };
    let sin = runtime_input(b"llvm.sin.f64", b"LLVM");
    assert_eq!(runtime.symbols(b"unknown-unknown-unknown", &[&sin, b"BC\xc0\xde"], b"LLVM").unwrap(), names());
}

#[test]
fn version_four_intrinsic_hints_avoid_reconstruction() {
    let runtime = Runtime { bitcode_comdats: bitcode, libcalls, bitcode_symbols: bitcode, intrinsic };
    let producer = b"LLVM";
    let input = versioned_runtime_input(b"llvm.cos.f32", producer, 4);
    RECONSTRUCTIONS.with(|count| count.set(0));
    assert_eq!(
        runtime.symbols(b"unknown-unknown-unknown", &[&input], producer).unwrap(),
        select(names(), Some(&[b"llvm.cos.f32".to_vec()]), id)
    );
    RECONSTRUCTIONS.with(|count| assert_eq!(count.get(), 0));
    runtime.symbols(b"unknown-unknown-unknown", &[&input], b"different LLVM").unwrap();
    RECONSTRUCTIONS.with(|count| assert_eq!(count.get(), 1));
}

fn runtime_input(name: &[u8], producer: &[u8]) -> Vec<u8> {
    versioned_runtime_input(name, producer, 3)
}

fn versioned_runtime_input(name: &[u8], producer: &[u8], version: u32) -> Vec<u8> {
    let mut strings = producer.to_vec();
    strings.extend_from_slice(name);
    let mut table = vec![0u8; 112];
    for (at, value) in [
        (0, version),
        (8, producer.len() as u32),
        (12, 76),
        (16, 1),
        (28, 88),
        (32, 1),
        (80, 1),
        (88, producer.len() as u32),
        (92, name.len() as u32),
        // Intrinsics are format-specific: resolution metadata excludes them.
        (108, (1 << 10) | (1 << 11)),
    ] {
        Le::put_at::<u32>(&mut table, at, value);
    }
    bitcode_with_symtab(&table, &strings)
}

#[test]
fn target_membership_preserves_compiler_libcall_order() {
    let supplied: Vec<_> =
        ["memcpy", "__future_runtime", "memset", "memcpy", "__gnu_f2h_ieee"].into_iter().map(str::to_owned).collect();
    let corrected = target_names(b"wasm32-unknown-unknown", supplied);
    assert_eq!(&corrected[..3], ["memcpy", "__future_runtime", "memset"]);
    assert_eq!(corrected.iter().filter(|name| name.as_str() == "memcpy").count(), 1);
    assert!(!corrected.iter().any(|name| name == "__gnu_f2h_ieee"));
    assert!(corrected.iter().any(|name| name == "memmove"));
    assert!(corrected[3..].windows(2).all(|pair| pair[0] < pair[1]));
}
