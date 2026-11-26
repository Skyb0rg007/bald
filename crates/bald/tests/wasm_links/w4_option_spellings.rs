#![cfg(target_os = "linux")]
use std::path::PathBuf;

use crate::w4_support::{LINKERS, W4, execute, export_kinds, node, stderr};
use bald_test_support_wasm_objects::Linker;
use serde_json::{Value, json};

#[test]
fn opt_in_phase_timing_preserves_output() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("timed", "int value=42; int result(void){return value;}", &[]);
    let inputs = [obj];
    let plain = std::fs::read(t.link(&inputs, &["--export=result"], Linker::Bald)).unwrap();
    let trace = t.path("phases.json");
    let trace_flag = format!("--time-trace={}", trace.display());
    let timed = t.link(&inputs, &["--export=result", "--time", &trace_flag], Linker::Bald);
    assert_eq!(std::fs::read(&timed).unwrap(), plain);
    assert_eq!(execute(&timed, "e.result()", "{}"), 42);
    let events: Value = serde_json::from_slice(&std::fs::read(&trace).unwrap()).unwrap();
    let events = events["traceEvents"].as_array().unwrap();
    let names: Vec<_> = events.iter().filter_map(|event| event["name"].as_str()).collect();
    for phase in ["wasm-gc", "wasm-layout", "wasm-emit"] {
        assert!(names.contains(&phase), "{names:?}");
    }
    for event in events {
        if event["name"].as_str().is_some_and(|name| name.starts_with("wasm-")) {
            assert!(event["args"].get("child cpu ms").is_some(), "{event}");
        }
    }
    // Bare --time-trace uses the final -o path, independent of option order.
    let other = t.path("later.wasm");
    let p = t.raw(Linker::Bald, &[&"--time-trace", &"--no-entry", &"--export=result", &inputs[0], &"-o", &other]);
    assert!(p.status.success(), "{}", stderr(&p));
    assert!(t.path("later.time-trace.json").exists());
}

#[test]
fn lld_option_spellings() {
    let Some(t) = W4::new(&["llvm-ar"]) else { return };
    let obj = t.obj("spellings", "int result(void){return 42;}", &[]);
    let cases: [&[&str]; 13] = [
        &["-O", "2"],
        &["-O9"],
        &["-E"],
        &["-no-pie"],
        &["--pie", "--no-pie"],
        &["-gc-sections"],
        &["-strip-debug"],
        &["-threads=1"],
        &["-entry=result"],
        &["-eresult"],
        &["-zstack-size=65536"],
        &["-export=result"],
        &["--mllvm=-enable-machine-outliner=never"],
    ];
    let out = t.path("joined.wasm");
    let joined = format!("-o{}", out.display());
    for flags in cases {
        for linker in LINKERS {
            let p = linker
                .command()
                .args(["--no-entry", "--export=result"])
                .args(flags)
                .arg(&obj)
                .arg(&joined)
                .output()
                .unwrap();
            assert!(p.status.success(), "{flags:?} {linker:?}: {}", stderr(&p));
            assert_eq!(execute(&out, "e.result()", "{}"), 42, "{flags:?} {linker:?}");
        }
    }
    for linker in LINKERS {
        assert!(t.raw(linker, &[&"-V"]).status.success(), "{linker:?}");
    }
    let lib = t.obj("library", "int answer(void){return 42;}", &[]);
    t.archive("libanswer.a", &[lib]);
    let dir = t.path("");
    let dir = dir.to_str().unwrap().trim_end_matches('/');
    let joined_path = format!("-library-path={dir}");
    for flags in [&["--library-path", dir, "--library", "answer"][..], &[&joined_path, "-library=answer"]] {
        for linker in LINKERS {
            let out = t.link(&[], &[&["--export=answer"], flags].concat(), linker);
            assert_eq!(execute(&out, "e.answer()", "{}"), 42, "{flags:?} {linker:?}");
        }
    }
}

#[test]
fn memory_option_precedence() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("memory_options", "int result(void){return 42;}", &[]);
    let cases: [(&[&str], Value, Value); 6] = [
        (&["--export-memory", "--import-memory"], json!(["env", "memory"]), json!("memory")),
        (&["--import-memory=host,heap", "--import-memory"], json!(["host", "heap"]), Value::Null),
        (&["--export-memory=heap", "--export-memory"], Value::Null, json!("heap")),
        (&["--export-memory=heap", "--import-memory=host,heap"], json!(["host", "heap"]), json!("heap")),
        (&["--shared", "--import-memory=host,heap"], json!(["host", "heap"]), Value::Null),
        // wasm-ld imports a bare name from env.
        (&["--import-memory=heap"], json!(["env", "heap"]), Value::Null),
    ];
    let js = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
              const i=WebAssembly.Module.imports(m).find(x=>x.kind==='memory');\
              const e=WebAssembly.Module.exports(m).find(x=>x.kind==='memory');\
              console.log(JSON.stringify([i?[i.module,i.name]:null,e?e.name:null]));";
    for (flags, import, export) in cases {
        for linker in LINKERS {
            let out = t.link(std::slice::from_ref(&obj), flags, linker);
            assert_eq!(node(js, &[&out]), json!([import, export]), "{flags:?} {linker:?}");
        }
    }
    for flags in [["--shared", "--export-memory"], ["--export-memory", "--shared"]] {
        for linker in LINKERS {
            let bad = t.path("bad.wasm");
            let p = t.raw(linker, &[&"--no-entry", &obj, &flags[0], &flags[1], &"-o", &bad]);
            assert!(!p.status.success(), "{flags:?} {linker:?}");
        }
    }
}

#[test]
fn shared_export_and_partial_gc_option_precedence() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("defaults", "int result(void){return 42;}", &["-fPIC", "-fvisibility=default"]);
    for flags in [["--no-export-dynamic", "--shared"], ["--shared", "--no-export-dynamic"]] {
        for linker in LINKERS {
            let exports = export_kinds(&t.link(std::slice::from_ref(&obj), &flags, linker));
            assert!(!exports.iter().any(|e| e.contains("result")), "{flags:?} {linker:?}: {exports:?}");
        }
    }
    let bad = t.path("bad.o");
    for flags in [["--gc-sections", "-r"], ["-r", "--gc-sections"]] {
        for linker in LINKERS {
            assert!(
                !t.raw(linker, &[&obj, &flags[0], &flags[1], &"-o", &bad]).status.success(),
                "{flags:?} {linker:?}"
            );
        }
    }
}

#[test]
fn response_quoting_spellings() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("apostrophe'input", "int result(void){return 42;}", &[]);
    let response = t.path("input.rsp");
    std::fs::write(&response, obj.to_str().unwrap()).unwrap();
    let input = PathBuf::from(format!("@{}", response.display()));
    let cases: [&[&str]; 4] = [
        &["--rsp-quoting=windows"],
        &["--rsp-quoting", "windows"],
        &["-rsp-quoting=windows"],
        &["-rsp-quoting", "windows"],
    ];
    for flags in cases {
        for linker in LINKERS {
            let out = t.link(std::slice::from_ref(&input), &[&["--export=result"], flags].concat(), linker);
            assert_eq!(execute(&out, "e.result()", "{}"), 42, "{flags:?} {linker:?}");
        }
    }
}

#[test]
fn explicit_entry_with_shared_and_partial() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("entry_options", "int result(void){return 42;}", &["-fPIC"]);
    let bad = t.path("bad.o");
    for flags in [["--entry=result", "-r"], ["-r", "--entry=result"]] {
        for linker in LINKERS {
            assert!(
                !t.raw(linker, &[&obj, &flags[0], &flags[1], &"-o", &bad]).status.success(),
                "{flags:?} {linker:?}"
            );
        }
    }
    for flags in [["--entry=result", "--shared"], ["--shared", "--entry=result"]] {
        for linker in LINKERS {
            let all = [&["--no-export-dynamic"][..], &flags].concat();
            let exports = export_kinds(&t.link(std::slice::from_ref(&obj), &all, linker));
            assert!(exports.iter().any(|e| e.contains("result")), "{flags:?} {linker:?}: {exports:?}");
        }
    }
}

#[test]
fn unknown_z_option_warning_policy() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj("z_options", "int result(void){return 42;}", &[]);
    for linker in LINKERS {
        for flags in [&[][..], &["--fatal-warnings"], &["--fatal-warnings", "--no-warnings"]] {
            if linker != Linker::Bald && flags.contains(&"--no-warnings") {
                continue;
            }
            let out = t.path("z.wasm");
            std::fs::write(&out, b"preserved").unwrap();
            let p = linker
                .command()
                .args(["--no-entry", "--export=result"])
                .arg(&obj)
                .args(["-z", "now"])
                .args(flags)
                .arg("-o")
                .arg(&out)
                .output()
                .unwrap();
            let context = format!("{linker:?} {flags:?}: {}", stderr(&p));
            if flags == ["--fatal-warnings"] {
                assert!(!p.status.success(), "{context}");
                assert_eq!(std::fs::read(&out).unwrap(), b"preserved", "{context}");
            } else {
                assert!(p.status.success(), "{context}");
                assert_eq!(execute(&out, "e.result()", "{}"), 42, "{context}");
            }
            if flags.is_empty() {
                assert!(stderr(&p).contains("unknown -z value"), "{context}");
            }
            if flags.contains(&"--no-warnings") {
                assert!(!stderr(&p).contains("unknown -z value"), "{context}");
            }
        }
    }
}

#[test]
fn invalid_options_and_memory() {
    let Some(t) = W4::new(&[]) else { return };
    let a = t.obj("a", "int result(void) { return 42; }", &[]);
    let cases: [&[&str]; 5] = [
        &["--as-needed"],
        &["--initial-memory=1"],
        &["--no-stack-first", "--initial-memory=65536"],
        &["--global-base=4294967296"],
        &["--max-memory=4295032832"],
    ];
    for flags in cases {
        let all = [&["--export=result"], flags].concat();
        let p = t.try_link(Linker::Bald, std::slice::from_ref(&a), &all, &t.path("bad.wasm"));
        assert!(!p.status.success(), "{flags:?}");
        assert!(!stderr(&p).contains("panicked"), "{flags:?}");
    }
}
