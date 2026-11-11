//! Debug references to discarded COMDAT locals are tombstoned, not GC roots.
use bald_wasm_binary::binary::{Reader, name, section, uint};

fn object(wide: bool, custom_name: &str) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut bytes, 3, &[1, 0]);
    section(&mut bytes, 10, &[1, 4, 0, 0x41, 42, 0x0b]);

    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    let mut comdat = vec![1];
    name(&mut comdat, "same_group");
    comdat.extend_from_slice(&[0, 1, 1, 0]); // flags, count, function kind, index
    section(&mut linking, 7, &comdat);
    let mut symbols = vec![2, 0, 2, 0]; // local function at index 0
    name(&mut symbols, "local_function");
    symbols.extend_from_slice(&[0, 0x20, 0]); // exported global alias of the same body
    name(&mut symbols, "run");
    section(&mut linking, 8, &symbols);
    section(&mut bytes, 0, &linking);

    let mut custom = Vec::new();
    name(&mut custom, custom_name);
    custom.resize(custom.len() + if wide { 8 } else { 4 }, 0);
    section(&mut bytes, 0, &custom);
    let mut relocs = Vec::new();
    name(&mut relocs, &format!("reloc.{custom_name}"));
    relocs.extend_from_slice(&[4, 1, if wide { 22 } else { 8 }, 0, 0, 0]);
    section(&mut bytes, 0, &relocs);
    if wide {
        let mut features = Vec::new();
        name(&mut features, "target_features");
        features.extend_from_slice(&[1, b'+']);
        name(&mut features, "memory64");
        section(&mut bytes, 0, &features);
    }
    bytes
}

fn custom<'a>(bytes: &'a [u8], label: &str) -> &'a [u8] {
    let mut reader = Reader::new(bytes);
    reader.take(8).unwrap();
    while !reader.done() {
        let kind = reader.byte().unwrap();
        let mut body = Reader::new(reader.blob().unwrap());
        if kind == 0 && body.name_ref().unwrap() == label {
            return &body.bytes[body.pos..];
        }
    }
    panic!("missing {label}");
}

fn link(wide: bool, no_gc: bool, custom_name: &str) -> anyhow::Result<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.o");
    let second = dir.path().join("second.o");
    let output = dir.path().join("output.wasm");
    let input = object(wide, custom_name);
    std::fs::write(&first, &input).unwrap();
    std::fs::write(&second, &input).unwrap();
    let mut args = vec!["--no-entry"];
    if wide {
        args.push("-mwasm64");
    }
    if no_gc {
        args.push("--no-gc-sections");
    }
    args.extend([first.to_str().unwrap(), second.to_str().unwrap(), "-o", output.to_str().unwrap()]);
    bald_wasm_frontend::run_impl(&args, false)?;
    Ok(std::fs::read(output).unwrap())
}

#[test]
fn discarded_local_debug_offsets_keep_live_values_and_exact_tombstones() {
    for wide in [false, true] {
        for no_gc in [false, true] {
            for (label, tombstone) in [(".debug_info", u64::MAX), (".debug_ranges", u64::MAX - 1)] {
                let bytes = link(wide, no_gc, label).unwrap();
                let payload = custom(&bytes, label);
                let width = if wide { 8 } else { 4 };
                assert_eq!(payload.len(), width * 2);
                // One retained function starts after the code-section count
                // and body-size bytes. Its duplicate has no output location.
                assert_eq!(&payload[..width], &2u64.to_le_bytes()[..width]);
                assert_eq!(&payload[width..], &tombstone.to_le_bytes()[..width]);
            }
        }
    }
}

#[test]
fn nondebug_custom_reference_to_discarded_local_still_errors() {
    for wide in [false, true] {
        let error = format!("{:#}", link(wide, true, ".runtime").unwrap_err());
        assert!(error.contains("reference to discarded COMDAT local symbol local_function"), "{error}");
    }
}
