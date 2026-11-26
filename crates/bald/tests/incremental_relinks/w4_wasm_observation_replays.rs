//! Trace, why-extract and map outputs of cached and uncached wasm links.
use bald_test_support_wasm_objects::{Linker, Scratch, execute};
use std::path::PathBuf;
use std::process::Output;

fn read(path: &std::path::Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

#[test]
fn observation_combinations_success_failure_and_map_edits() {
    let Some(t) = Scratch::new(&["clang", "llvm-ar"], true) else { return };
    let sections = ["-ffunction-sections", "-fdata-sections"];
    let root = t.compile(
        "observe_root",
        "int middle(void); __attribute__((weak)) int unused(void); \
         int result(void){return middle()+(unused?unused():0);}",
        &sections,
    );
    let middle = t.compile("observe_middle", "int leaf(void); int middle(void){return leaf()+1;}", &sections);
    let leaf = t.compile("observe_leaf", "int leaf(void){return 41;}", &sections);
    let unused = t.compile("observe_unused", "int unused(void){return 90;}", &sections);
    let missing = t.compile("observe_failure", "int absent(void); int failure(void){return absent();}", &sections);
    let archive = t.archive("observe.a", &[middle, leaf, unused]);
    let output = t.path("observe.wasm");
    let why = t.path("observe.tsv");
    let why_flag = format!("--why-extract={}", why.display());
    let mut selected_module = None;
    for failure in [false, true] {
        let mut inputs = vec![root.clone(), archive.clone(), archive.clone()];
        let mut exports = vec!["--export=result"];
        if failure {
            inputs.push(missing.clone());
            exports.push("--export=failure");
        }
        let traces: [&[&str]; 4] = [
            &[],
            &["--trace"],
            &["--trace-symbol=middle", "--trace-symbol=unused"],
            &["--trace", "--trace-symbol=middle", "--trace-symbol=unused"],
        ];
        for flags in traces {
            let link = |linker: Linker, extra: &[&str], cache: Option<&PathBuf>| -> Output {
                let mut command = linker.command();
                if let Some(cache) = cache {
                    command.env("BALD_CACHE", cache);
                }
                let args = [&["--no-entry"], &exports[..], flags, extra, &[&why_flag]].concat();
                command.args(args).args(&inputs).arg("-o").arg(&output).output().unwrap()
            };
            let _ = std::fs::remove_file(&why);
            let expected = link(Linker::Lld, &[], None);
            if !failure {
                assert!(expected.status.success(), "{}", String::from_utf8_lossy(&expected.stderr));
            }
            let expected_why = read(&why);
            for threads in ["--threads=1", "--threads=4"] {
                for cache in [PathBuf::from("0"), t.path("observe.cache")] {
                    let context = format!("failure {failure} {flags:?} {threads} {cache:?}");
                    let _ = std::fs::remove_file(&why);
                    let previous = read(&output);
                    let actual = link(Linker::Bald, &[threads], Some(&cache));
                    assert_eq!(actual.status.success(), !failure, "{context}");
                    assert_eq!(actual.stdout, expected.stdout, "{context}");
                    assert_eq!(read(&why), expected_why, "{context}");
                    if failure {
                        assert_eq!(read(&output), previous, "{context}");
                    } else {
                        let module = read(&output).unwrap();
                        assert_eq!(selected_module.get_or_insert_with(|| module.clone()), &module, "{context}");
                        assert_eq!(execute(&output, "e.result()", "{}"), 42, "{context}");
                    }
                }
            }
        }
    }
    for destination in ["first.map", "second.map"] {
        let report = t.path(destination);
        let map = format!("--Map={}", report.display());
        let link = |cache: PathBuf| {
            let mut command = Linker::Bald.command();
            command.env("BALD_CACHE", cache).args(["--no-entry", "--export=result", &map]);
            let result = command.arg(&root).arg(&archive).arg("-o").arg(&output).output().unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        };
        for _ in 0..2 {
            link(t.path("map.cache"));
            let saved = std::fs::read(&report).unwrap();
            assert!(saved.windows(6).any(|w| w == b"result"));
            std::fs::write(&report, "corrupt previous report").unwrap();
            link(PathBuf::from("0"));
            assert_eq!(saved, std::fs::read(&report).unwrap(), "{destination}");
        }
    }
}
