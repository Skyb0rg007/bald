use bald_llvm_irsymtab::bitstream::extract;
use bald_test_support_bitcode::{Writer, blob};

fn file() -> Vec<u8> {
    let mut w = Writer::bitcode();
    w.block(13, &[0; 4]);
    w.block(8, &[0; 4]);
    w.block(25, &blob(b"symbols"));
    w.block(23, &blob(b"strings"));
    w.bytes
}

fn wrapped(words: &[u32], raw: &[u8]) -> Vec<u8> {
    let mut wrapped: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    wrapped.extend(raw);
    wrapped
}

#[test]
fn extracts_borrowed_tables_and_wrapped_payloads() {
    let bytes = file();
    let tables = extract(&bytes).unwrap();
    assert_eq!(
        (tables.symbols, tables.strings, tables.modules),
        (b"symbols".as_slice(), b"strings".as_slice(), 1)
    );
    assert!(tables.symbols.as_ptr() >= bytes.as_ptr());
    assert!(tables.symbols.as_ptr() < bytes.as_ptr().wrapping_add(bytes.len()));
    let mut wrapped = wrapped(&[0x0b17c0de, 0, 20, bytes.len() as u32, 0], &bytes);
    wrapped.extend([0xff; 16]);
    assert_eq!(extract(&wrapped).unwrap().strings, b"strings");
}

#[test]
fn concatenation_keeps_first_tables_and_counts_every_module() {
    let mut bytes = file();
    bytes.extend_from_slice(&file()[4..]);
    let tables = extract(&bytes).unwrap();
    assert_eq!(tables.modules, 2);
    assert_eq!(tables.symbols, b"symbols");
    assert_eq!(tables.strings, b"strings");
    let mut w = Writer::bitcode();
    w.block(0, &[0; 4]);
    assert_eq!(extract(&w.bytes).unwrap().modules, 0);
}

#[test]
fn wrappers_use_explicit_offset_and_length_like_llvm() {
    let raw = file();
    let wrapped = wrapped(&[0x0b17c0de, 7, 16, raw.len() as u32], &raw);
    assert_eq!(extract(&wrapped).unwrap().symbols, b"symbols");
}

#[test]
fn inherited_abbreviations_are_scoped_and_precede_local_definitions() {
    let mut info = Writer::default();
    info.set_bid(25);
    info.define_blob(3, 1);
    info.set_bid(23);
    info.define_blob(3, 99); // ID 4 differs by block.
    info.end();
    let mut symbols = Writer::default();
    symbols.define_blob(3, 99); // Local ID 5 follows inherited ID 4.
    symbols.blob_record(5, b"ignored");
    symbols.blob_record(4, b"symbols");
    symbols.end();
    let mut strings = Writer::default();
    strings.define_blob(3, 1);
    strings.blob_record(4, b"ignored");
    strings.blob_record(5, b"strings");
    strings.end();
    let mut file = Writer::bitcode();
    // Legal top-level definitions must not become local table abbreviations.
    file.define_blob(2, 77);
    file.block(0, &info.bytes);
    file.block(8, &[0; 4]);
    file.block(25, &symbols.bytes);
    file.block(23, &strings.bytes);
    let tables = extract(&file.bytes).unwrap();
    assert_eq!(tables.modules, 1);
    assert_eq!(tables.symbols, b"symbols");
    assert_eq!(tables.strings, b"strings");
    for i in 0..file.bytes.len() {
        let mut corrupt = file.bytes.clone();
        corrupt[i] ^= 0xff;
        let _ = extract(&corrupt);
    }
}

#[test]
fn concatenated_real_modules_decline_the_first_modules_summary() {
    use std::process::Command;
    if !["clang", "llvm-cat"].iter().all(|tool| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    }) {
        eprintln!("skipping: clang/llvm-cat unavailable");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    for (name, source) in [
        (
            "a",
            "extern int second(void); int first(void){return second();}",
        ),
        ("b", "int second(void){return 42;}"),
    ] {
        let input = directory.path().join(format!("{name}.c"));
        std::fs::write(&input, source).unwrap();
        let output = Command::new("clang")
            .args(["-flto", "-c"])
            .arg(input)
            .arg("-o")
            .arg(directory.path().join(format!("{name}.bc")))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let output = Command::new("llvm-cat")
        .current_dir(directory.path())
        .args(["-b", "a.bc", "b.bc", "-o", "both.bc"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let bytes = std::fs::read(directory.path().join("both.bc")).unwrap();
    assert_eq!(extract(&bytes).unwrap().modules, 2);
    assert!(bald_llvm_irsymtab::linker_symbols_with_dependencies(&bytes).is_none());
}
