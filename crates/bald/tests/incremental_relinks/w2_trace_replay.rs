#![cfg(target_os = "linux")]
//! An incremental link with a cached archive replays wasm-ld's traces.
use bald_test_support_wasm_objects::{Linker, Scratch, execute};
use serde_json::json;

#[test]
fn trace_replay_with_incremental_archive_cache() {
    let Some(t) = Scratch::new(&["clang", "llvm-ar"], true) else { return };
    let root = t.compile("trace_cached_root", "int middle(void); int result(void){return middle();}", &[]);
    let member = t.compile("trace_cached_member", "int middle(void){return 42;}", &[]);
    let unused = t.compile("trace_cached_unused", "int unused(void){return 17;}", &[]);
    let archive = t.archive("trace-cache.a", &[member, unused]);
    let output = t.path("trace-cache.wasm");
    let flags = ["--no-entry", "--export=result", "--trace", "--trace-symbol=middle", "--trace-symbol=unused"];
    for inputs in [[&archive, &root], [&root, &archive]] {
        let reference = Linker::Lld.command().args(flags).args(inputs).arg("-o").arg(&output).output().unwrap();
        assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));
        for _ in 0..2 {
            let result = Linker::Bald
                .command()
                .env("BALD_CACHE", t.path("trace-state"))
                .args(flags)
                .arg("--incremental")
                .args(inputs)
                .arg("-o")
                .arg(&output)
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            assert_eq!(result.stdout, reference.stdout, "{inputs:?}");
            assert_eq!(execute(&output, "e.result()", "{}"), json!(42));
        }
    }
}
