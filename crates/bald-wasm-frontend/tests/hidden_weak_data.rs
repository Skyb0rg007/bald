//! Hidden weak undefined data cannot be preempted: like wasm-ld, a dynamic
//! link gives it a zero internal GOT entry rather than a GOT.mem import.
//! The fixture is `fixtures/hidden_weak_data.c` built with
//! `clang --target=wasm32 -O1 -fPIC -c`.

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn hidden_weak_undefined_data_is_not_imported() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("hidden_weak_data.o");
    std::fs::write(&input, include_bytes!("fixtures/hidden_weak_data.o")).unwrap();
    for mode in ["-shared", "-pie"] {
        let output = dir.path().join(format!("out{mode}.wasm"));
        let args = [
            "--experimental-pic",
            mode,
            "--no-entry",
            "--export=hidden_address",
            "--export=weak_address",
            input.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
        ];
        bald_wasm_frontend::run_impl(&args, false).unwrap();
        let bytes = std::fs::read(&output).unwrap();
        assert!(contains(&bytes, b"\x07GOT.mem\x04wdat"), "{mode}");
        assert!(!contains(&bytes, b"\x07GOT.mem\x04hdat"), "{mode}");
    }
}
