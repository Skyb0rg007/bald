//! Standard-output links, map precedence, constructor and destructor
//! dispatchers, weak stub dependencies, MVP indirect-table objects through
//! partial links and PIC-relative relocations, against wasm-ld.

use crate::w1_support::{W, argv, tool};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::path::{Path, PathBuf};

fn stdout_link(t: &W, linker: Linker, flags: &[&str], obj: &Path, cached: bool) -> Vec<u8> {
    let mut command = linker.command();
    if cached {
        command.env_remove("BALD_CACHE");
    }
    let output =
        command.current_dir(t.path("")).arg("--no-entry").args(flags).arg(obj).args(["-o", "-"]).output().unwrap();
    assert!(output.status.success(), "{linker:?} {flags:?}: {}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

fn no_cache_files(t: &W) -> bool {
    std::fs::read_dir(t.path("")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".bald-cache"))
}

/// The stream must also be a usable input to a later link.
#[test]
fn stdout_output_is_a_usable_module() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("stdout", "int result(void){return 42;}", &[]);
    for linker in LINKERS {
        let mut variants: Vec<&[&str]> = vec![&[], &["-r"], &["--build-id=sha1"]];
        if linker == Linker::Bald {
            variants.push(&["--incremental"]);
        }
        for flags in variants {
            let stdout = stdout_link(&t, linker, flags, &obj, flags == ["--incremental"]);
            assert!(stdout.starts_with(b"\0asm\x01\0\0\0"), "{linker:?} {flags:?}");
            assert!(!t.path("-").exists());
            assert!(no_cache_files(&t));
            let output = t.path("stdout.wasm");
            std::fs::write(&output, &stdout).unwrap();
            if flags == ["-r"] {
                let output = t.link(&[output], &["--export=result"], Linker::Lld);
                assert_eq!(t.execute(&output, "e.result()", "{}"), json!(42));
            }
        }
    }
}

#[test]
fn stdout_output_streams_large_data() {
    let Some(t) = W::new() else { return };
    let obj =
        t.obj("stdout_large", "unsigned char payload[2*1024*1024]={1};int result(void){return payload[0]+41;}", &[]);
    for linker in LINKERS {
        let stdout = stdout_link(&t, linker, &["--export=result"], &obj, false);
        let output = t.path("stdout-large.wasm");
        std::fs::write(&output, &stdout).unwrap();
        assert!(stdout.len() > 2 * 1024 * 1024);
        assert_eq!(t.execute(&output, "e.result()", "{}"), json!(42));
        assert!(!t.path("-").exists());
    }
}

#[test]
fn print_map_overrides_map_file_in_either_order() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("map_precedence", "int result(void){return 42;}", &[]);
    for linker in LINKERS {
        for flags in [["--print-map", "--Map=unused.map"], ["--Map=unused.map", "--print-map"]] {
            let args =
                argv(&[&"--no-entry", &"--export=result", &flags[0], &flags[1], &obj, &"-o", &t.path("map.wasm")]);
            let result = t.run_ok(linker, &args);
            assert!(result.stdout.contains("result"), "{linker:?} {flags:?}");
            assert!(!t.path("unused.map").exists());
        }
    }
}

#[test]
fn thinlto_zero_jobs_links() {
    let Some(t) = W::new() else { return };
    for mode in [&[][..], &["-flto=thin"]] {
        let obj = t.obj("zero_jobs", "int result(void){return 42;}", mode);
        t.compare(&[obj], &["--export=result", "--thinlto-jobs=0"], "e.result()", json!(42), "{}");
    }
}

const LTO_MODES: [&[&str]; 3] = [&[], &["-flto=full"], &["-flto=thin"]];

#[test]
fn archive_destructor_dispatcher_runs_after_commands() {
    let Some(t) = W::new() else { return };
    for mode in LTO_MODES {
        let main = t.obj("command", "int count; int result(void){return ++count;}", mode);
        let dtor = t.obj("dtor", "extern int count; void __wasm_call_dtors(void){count+=10;}", mode);
        let archive = t.ar("rcs", "dtors.a", std::slice::from_ref(&dtor));
        for inputs in [[&main, &dtor], [&main, &archive], [&archive, &main]] {
            t.compare(&inputs, &["--export=result"], "[e.result(),e.result()]", json!([1, 12]), "{}");
        }
    }
}

#[test]
fn ignored_destructor_dispatcher_imports_nothing() {
    let Some(t) = W::new() else { return };
    let main = t.obj("command", "int result(void){return 42;}", &[]);
    let poison = t.obj("ignored_dtor", "extern void missing(void); void __wasm_call_dtors(void){missing();}", &[]);
    for flags in [
        &["--export=__wasm_call_ctors"][..],
        &["--export-if-defined=__wasm_call_ctors"],
        &["--shared"],
        &["--pie", "--export=__wasm_call_ctors"],
    ] {
        for linker in LINKERS {
            let flags = [&["--export=result"][..], flags].concat();
            let output = t.link(&[&main, &poison], &flags, linker);
            let names = crate::w1_support::entry_names(&output, crate::w1_support::MODULE_IMPORTS);
            assert!(!names.contains(&"missing".to_owned()), "{linker:?} {flags:?}");
        }
    }
}

#[test]
fn dead_constructor_reference_disables_command_wrappers() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "dead_ctor_reference",
        "volatile int count; __attribute__((constructor)) void init(void){count++;}\
         extern void __wasm_call_ctors(void); void dead(void){__wasm_call_ctors();}\
         int result(void){return count;}",
        &[],
    );
    t.compare(&[obj], &["--export=result"], "[e.result(),e.result()]", json!([0, 0]), "{}");
}

#[test]
fn constructor_reference_from_archive_matches_wasm_ld() {
    let Some(t) = W::new() else { return };
    for mode in LTO_MODES {
        let main = t.obj(
            "lifecycle_main",
            "volatile int count; __attribute__((constructor)) void init(void){count++;}\
             int result(void){return count;}",
            mode,
        );
        let suppress = t.obj(
            "lifecycle_suppress",
            "extern void __wasm_call_ctors(void); void dead(void){__wasm_call_ctors();}",
            mode,
        );
        let archive = t.ar("rcs", "suppress.a", std::slice::from_ref(&suppress));
        for (inputs, flags, expected) in [
            ([&main, &suppress], &[][..], json!([0, 0])),
            ([&main, &archive], &[], json!([1, 2])),
            ([&main, &archive], &["--undefined=dead"], json!([0, 0])),
        ] {
            let flags = [&["--export=result"][..], flags].concat();
            let observations: Vec<_> = [Linker::Lld, Linker::Bald]
                .map(|linker| t.execute(&t.link(&inputs, &flags, linker), "[e.result(),e.result()]", "{}"))
                .into();
            assert_eq!(observations[0], observations[1], "{mode:?} {flags:?}");
            if mode.is_empty() {
                assert_eq!(observations[0], expected, "{flags:?}");
            }
        }
    }
}

#[test]
fn user_constructor_dispatcher_is_a_duplicate_symbol() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("user_ctors", "void __wasm_call_ctors(void){}", &[]);
    for linker in LINKERS {
        for input in [obj.clone(), t.partial(&[&obj], &[], linker)] {
            let output = t.path("duplicate-ctors.wasm");
            std::fs::write(&output, b"previous output").unwrap();
            let result = t.run(linker, &argv(&[&"--no-entry", &input, &"-o", &output]));
            assert!(!result.ok);
            assert!(result.stderr.contains("duplicate symbol"), "{}", result.stderr);
            assert!(result.stderr.contains("__wasm_call_ctors"), "{}", result.stderr);
            assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
        }
    }
}

#[test]
fn weak_stub_dependencies_are_exported() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "weak_stub",
        "__attribute__((weak)) extern int host(void);int result(void){return host ? host() : 0;}",
        &[],
    );
    let glue = t.obj("weak_glue", "int glue(void){return 42;}", &[]);
    let archive = t.ar("rcs", "glue.a", &[glue]);
    let stub = t.path("host.so");
    std::fs::write(&stub, "#STUB\nhost: glue\n").unwrap();
    for linker in LINKERS {
        let output = t.link(&[&obj, &stub, &archive], &["--export=result"], linker);
        assert_eq!(t.execute(&output, "e.glue()", "{env:{host:()=>0}}"), json!(42), "{linker:?}");
    }
}

/// Drops table-number relocations and the `__indirect_function_table`
/// symbol (index 3) from obj2yaml output: new assemblers emit both even with
/// reference-types disabled, so this models the old MVP ABI.
fn strip_table_abi(yaml: &str) -> String {
    let lines: Vec<&str> = yaml.lines().collect();
    let field = |line: &str, indent: &str, key: &str| -> Option<String> {
        let rest = line.strip_prefix(indent)?.strip_prefix(key)?.strip_prefix(':')?;
        rest.starts_with(' ').then(|| rest.trim().to_owned())
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let at = |k: usize| lines.get(i + k).copied().unwrap_or("");
        if field(at(0), "      - ", "Type").as_deref() == Some("R_WASM_TABLE_NUMBER_LEB")
            && field(at(1), "        ", "Index").is_some_and(|v| v.chars().all(|c| c.is_ascii_digit()))
            && field(at(2), "        ", "Offset").is_some()
        {
            i += 3;
            continue;
        }
        if field(at(0), "      - ", "Index").as_deref() == Some("3")
            && field(at(1), "        ", "Kind").as_deref() == Some("TABLE")
            && field(at(2), "        ", "Name").as_deref() == Some("__indirect_function_table")
            && field(at(3), "        ", "Flags").is_some()
            && field(at(4), "        ", "Table").as_deref() == Some("0")
        {
            i += 5;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n") + "\n"
}

fn legacy_table_object(obj: &Path) {
    let yaml = tool("obj2yaml", &[obj]);
    let path = obj.with_extension("yaml");
    std::fs::write(&path, strip_table_abi(&yaml)).unwrap();
    tool("yaml2obj", &argv(&[&path, &"-o", &obj]));
}

fn explicit_table(t: &W, name: &str) -> PathBuf {
    t.assembled(name, ".tabletype tab, externref\n.globl tab\ntab:\n", &["-mreference-types"])
}

/// MVP objects have no explicit indirect-table symbol.
#[test]
fn partial_legacy_indirect_and_explicit_table_symbols() {
    let Some(t) = W::with(&["obj2yaml", "yaml2obj"]) else { return };
    let table = explicit_table(&t, "explicit_table");
    let caller = t.obj(
        "legacy_table",
        "int plus(int x){return x+1;}int (*volatile ptr)(int)=plus; int result(void){return ptr(41);}",
        &["-mno-reference-types"],
    );
    legacy_table_object(&caller);
    for producer in LINKERS {
        let partial = t.partial(&[&table, &caller], &[], producer);
        for consumer in LINKERS {
            let output = t.link(&[&partial], &["--export=result"], consumer);
            assert_eq!(t.execute(&output, "e.result()", "{}"), json!(42), "{producer:?} {consumer:?}");
        }
    }
}

#[test]
fn repeated_partial_links_keep_the_legacy_table_abi() {
    let Some(t) = W::with(&["obj2yaml", "yaml2obj"]) else { return };
    let table = explicit_table(&t, "late_table");
    let first = t.obj(
        "first_stage",
        "int plus(int x){return x+1;}int (*volatile ptr)(int)=plus; int result(void){return ptr(41);}",
        &["-mno-reference-types"],
    );
    let second = t.obj(
        "second_stage",
        "int twice(int x){return x*2;}int (*volatile ptr2)(int)=twice; int other(void){return ptr2(21);}",
        &["-mno-reference-types"],
    );
    for obj in [&first, &second] {
        legacy_table_object(obj);
    }
    let archive = t.ar("rcs", "late.a", &[second]);
    for producer in LINKERS {
        let stage1 = t.partial(&[&first], &[], producer);
        for explicit in [vec![], vec![table.clone()]] {
            // Whole-archive guarantees the second indirect call participates
            // in the second stage, including with GC at the final link.
            let mut inputs = vec![stage1.clone()];
            inputs.extend(explicit);
            inputs.extend([PathBuf::from("--whole-archive"), archive.clone(), PathBuf::from("--no-whole-archive")]);
            let stage2 = t.partial(&inputs, &[], producer);
            for consumer in LINKERS {
                let output = t.link(&[&stage2], &["--export=result", "--export=other"], consumer);
                assert_eq!(t.execute(&output, "[e.result(),e.other()]", "{}"), json!([42, 42]));
            }
        }
    }
}

#[test]
fn pic_relative_relocations_with_dynamic_got() {
    let Some(t) = W::new() else { return };
    // LLD 23's wasm64 side module imports a table64, which Node runs from 24.
    for wide in [false, true].into_iter().filter(|&wide| !wide || bald_test_support_wasm_objects::node_runs_wasm64()) {
        let pointer = if wide { "i64" } else { "i32" };
        let mut source = String::from(".functype target () -> (i32)\n.globl target\ntarget:\n");
        source.push_str(".functype target () -> (i32)\ni32.const 42\nend_function\n");
        for (name, instruction) in [
            ("mem_offset", format!("{pointer}.const value@MBREL")),
            ("mem_got", "global.get value@GOT".to_owned()),
            ("table_offset", format!("{pointer}.const target@TBREL")),
            ("table_got", "global.get target@GOT".to_owned()),
            ("tls_offset", format!("{pointer}.const tls_value@TLSREL")),
            ("tls_got", "global.get tls_value@GOT@TLS".to_owned()),
        ] {
            source.push_str(&format!(
                ".section .text.{name},\"\",@\n.globl {name}\n{name}:\n.functype {name} () -> ({pointer})\n{instruction}\nend_function\n"
            ));
        }
        source.push_str(
            ".section .data.value,\"\",@\n.globl value\n.p2align 2\nvalue:\n.int32 42\n.size value, 4\n\
             .section .tdata.tls_value,\"T\",@\n.globl tls_value\n.p2align 2\ntls_value:\n.int32 21\n.size tls_value, 4\n",
        );
        let mut flags = vec!["-matomics", "-mbulk-memory"];
        if wide {
            flags.insert(0, "--target=wasm64");
        }
        let obj = t.assembled("relative_got", &source, &flags);
        for linker in LINKERS {
            let mut flags = vec!["--shared", "--export-all", "--extra-features=atomics,bulk-memory"];
            if wide {
                flags.push("-mwasm64");
            }
            let output = t.link(&[&obj], &flags, linker);
            let value = t.shared_execute(
                &output,
                "[Number(a.mem_got())-Number(a.mem_offset()),\
                 Number(b.mem_got())-Number(b.mem_offset()),\
                 Number(a.tls_offset())===Number(a.tls_value.value),\
                 Number(b.tls_offset())===Number(b.tls_value.value),\
                 Number(a.table_offset()), Number(b.table_offset()),\
                 table.get(tableIndex(Number(a.table_got())))()]",
                "{}",
                wide,
                0,
            );
            assert_eq!(value, json!([4096, 8192, true, true, 0, 0, 42]), "{wide} {linker:?}");
        }
    }
}
