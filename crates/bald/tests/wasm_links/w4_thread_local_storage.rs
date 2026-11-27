#![cfg(target_os = "linux")]
use crate::harness::{W, custom_sections, execute_with, node_json};
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::Linker;
use serde_json::json;

/// Exported TLS globals hold the offset from `__tls_base`, as in wasm-ld,
/// with or without shared memory.
#[test]
fn tls_export_is_tls_offset() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "tls_export",
        "int pad=1; _Thread_local int first=1; _Thread_local int tv=7;
         int get(void){return tv+pad+first;}
         void *address(void){return &tv;}
         void *base(void){return __builtin_wasm_tls_base();}",
        &["-matomics", "-mbulk-memory"],
    );
    for memory in [&["--shared-memory", "--max-memory=131072"][..], &[]] {
        for linker in LINKERS {
            let flags = [memory, &["--export=get", "--export=address", "--export=base", "--export=tv"]].concat();
            let out = t.link(std::slice::from_ref(&obj), &flags, linker);
            assert_eq!(execute_with(&out, "e.get()", "{}"), 9, "{memory:?} {linker:?}");
            let pair = execute_with(&out, "[e.address()-e.base(),e.tv.value]", "{}");
            assert_eq!(pair[1], pair[0], "{memory:?} {linker:?}");
            assert!(pair[1].as_i64().unwrap() < 8, "{memory:?} {linker:?}");
        }
    }
}

#[test]
fn tls_relocation_against_non_tls_data() {
    let Some(t) = W::new() else { return };
    let obj = t.assembled(
        "tls_non_tls",
        r#"
.functype result () -> (i32)
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
i32.const x@TLSREL
i32.const t@TLSREL
i32.add
end_function
.section .tdata.t,"T",@
.globl t
.p2align 2
t:
.int32 1
.size t, 4
.section .data.x,"",@
.globl x
.p2align 2
x:
.int32 5
.size x, 4
.section .custom_section.target_features,"",@
.int8 2
.int8 43
.int8 7
.ascii "atomics"
.int8 43
.int8 11
.ascii "bulk-memory"
"#,
        &[],
    );
    for linker in LINKERS {
        let flags = ["--export=result", "--shared-memory", "--max-memory=131072"];
        let failed = t.try_link(linker, std::slice::from_ref(&obj), &flags, &t.path("tls-non-tls.wasm"));
        assert!(!failed.ok(), "{linker:?}");
        assert!(
            failed.stderr.contains(
                "relocation R_WASM_MEMORY_ADDR_TLS_SLEB cannot be used against `x` in non-TLS section: .data"
            ),
            "{linker:?}: {}",
            failed.stderr
        );
        t.link(std::slice::from_ref(&obj), &["--export=result"], linker);
    }
}

#[test]
fn tls_in_unshared_memory() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "a",
        "_Thread_local int value=21; int result(void) { return value*2; }",
        &["-matomics", "-mbulk-memory", "-ftls-model=local-exec"],
    );
    assert_eq!(execute_with(&t.link(&[a], &["--export=result"], Linker::Bald), "e.result()", "{}"), 42);
}

const PIC_TLS_LOADER: &str = r#"
const fs = require('fs'), wide = WIDE, ptr = n => wide ? BigInt(n) : n, num = Number;
const results = [];
for (const [mainBase, sideBase] of [[0, 4096], [4096, 1024], [49152, 16384], [100008, 8]]) {
  const memory = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
    0,97,115,109,1,0,0,0,5,4,1,wide?5:1,4,8,7,10,1,6,109,101,109,111,114,121,2,0]))).exports.memory;
  const table = new WebAssembly.Table({initial: 4, element: 'anyfunc'});
  const load = (path, base) => {
    const module = new WebAssembly.Module(fs.readFileSync(path));
    const got = {};
    for (const i of WebAssembly.Module.imports(module))
      if (i.module === 'GOT.mem') got[i.name] = new WebAssembly.Global({value: wide ? 'i64' : 'i32', mutable: true}, ptr(0));
    const e = new WebAssembly.Instance(module, {'GOT.mem': got, env: {memory, __indirect_function_table: table,
      __memory_base: ptr(base), __table_base: ptr(0), __table_base32: 0}}).exports;
    for (const [name, g] of Object.entries(got)) g.value = ptr(base + num(e[name].value));
    e.__wasm_apply_data_relocs?.();
    return e;
  };
  const main = load(process.argv[1], mainBase), side = load(process.argv[2], sideBase);
  const view = new DataView(memory.buffer);
  results.push([main.get(), side.get(), main.bump(), main.bump(), side.bump(),
    main.through(), side.through(), view.getInt32(num(main.address()), true),
    num(main.base()) - mainBase, num(side.base()) - sideBase,
    num(main.__tls_base.value) === num(main.base()), num(side.__tls_base.value) === num(side.base()),
    num(main.address()) - num(main.base()) === num(main.value.value),
    num(side.address()) - num(side.base()) === num(side.value.value)]);
}
console.log(JSON.stringify(results));"#;

/// wasm-ld 23 accepts PIC TLS without `--shared-memory` but reads the wrong
/// addresses (PARITY.md), so bald differs on purpose: the TLS block stays in
/// the one PIC data segment, and `__wasm_apply_global_relocs` sets a mutable
/// `__tls_base` to `__memory_base` plus the block's offset. A PIE and a side
/// module in one memory each find their own TLS at any pair of bases.
#[test]
fn pic_tls_without_shared_memory() {
    let Some(t) = W::new() else { return };
    let source = "
        int normal = 7;
        _Thread_local int first = 1;
        _Thread_local int value = 8;
        _Thread_local int counter;
        _Thread_local int *pointer = &normal;
        int get(void) { return value; }
        int bump(void) { return ++counter + first; }
        int through(void) { return *pointer; }
        int *address(void) { return &value; }
        void *base(void) { return __builtin_wasm_tls_base(); }";
    for wide in [false, true] {
        if wide && !bald_test_support_wasm_objects::node_runs_wasm64() {
            continue;
        }
        let mut flags = vec!["-fPIC", "-fvisibility=default", "-matomics", "-mbulk-memory"];
        if wide {
            flags.push("--target=wasm64");
        }
        let obj = t.obj("pic_tls", source, &flags);
        let width: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for inputs in [vec![obj.clone()], vec![t.partial(std::slice::from_ref(&obj), width, Linker::Bald)]] {
            let main = t.path("pic-tls-main.wasm");
            let pie = [&["--pie", "--import-memory", "--export-all"], width].concat();
            std::fs::copy(t.link(&inputs, &pie, Linker::Bald), &main).unwrap();
            let side = t.link(&inputs, &[&["--shared", "--export-all"], width].concat(), Linker::Bald);
            // The TLS block follows `normal` (and its alignment) in each
            // module's data.
            let offset = if wide { 8 } else { 4 };
            let results = node_json(&[], &PIC_TLS_LOADER.replace("WIDE", &wide.to_string()), &[&main, &side]);
            let row = json!([8, 8, 2, 3, 2, 7, 7, 8, offset, offset, true, true, true, true]);
            assert_eq!(results, json!([row, row, row, row]), "wide {wide} {inputs:?}");
        }
    }
}

#[test]
fn tls_only_pic_active_data() {
    let Some(t) = W::new() else { return };
    for wide in [false, true] {
        if wide && !bald_test_support_wasm_objects::node_runs_wasm64() {
            continue;
        }
        let width: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for visibility in ["hidden", "default"] {
            let visibility_flag = format!("-fvisibility={visibility}");
            let mut flags = vec!["-fPIC", &visibility_flag, "-matomics", "-mbulk-memory"];
            if wide {
                flags.push("--target=wasm64");
            }
            let obj = t.obj(
                "tls_only",
                "_Thread_local int value=42; _Thread_local int zero;\
                 int get(void){return value+zero;} int *address(void){return &value;}",
                &flags,
            );
            for inputs in [vec![obj.clone()], vec![t.partial(std::slice::from_ref(&obj), width, Linker::Bald)]] {
                for mode in ["--pie", "--shared"] {
                    let flags = [&[mode, "--import-memory", "--export=get", "--export=address"], width].concat();
                    let output = t.link(&inputs, &flags, Linker::Bald);
                    let expression = "[a.get(),b.get(),Number(a.address())-4096,Number(b.address())-8192]";
                    assert_eq!(
                        t.shared_execute(&output, expression, "{}", wide, 0x55),
                        json!([42, 42, 0, 0]),
                        "{wide} {visibility} {inputs:?} {mode}"
                    );
                }
            }
        }
    }
}

const TLS_FEATURE_SOURCE: &str = r#"
.globaltype __tls_base, i32
.functype get () -> (i32)
.section .text.get,"",@
.globl get
.type get,@function
get:
.functype get () -> (i32)
global.get __tls_base
i32.const value@TLSREL
i32.add
i32.load 0
end_function
.functype through_got () -> (i32)
.section .text.through_got,"",@
.globl through_got
.type through_got,@function
through_got:
.functype through_got () -> (i32)
global.get value@GOT@TLS
i32.load 0
end_function
.section .tdata.pad,"T",@
.globl pad
.p2align 2
pad:
.int32 1
.size pad, 4
.section .tdata.value,"T",@
.globl value
.hidden value
.p2align 2
value:
.int32 42
.size value, 4
"#;

/// As in wasm-ld, live TLS needs the atomics and bulk-memory features, in
/// every output kind. Beyond them, PIC TLS without shared memory needs none:
/// the TLS block is active data, startup code sets `__tls_base` (no
/// extended-const), and PIC output always allows the mutable globals it
/// defines and `--export-all` exports. A TLS GOT entry is the variable's
/// address, like any data GOT entry.
#[test]
fn tls_features() {
    let Some(t) = W::new() else { return };
    let featureless = t.assembled("tls_featureless", TLS_FEATURE_SOURCE, &[]);
    for mode in [&[][..], &["--pie"], &["--shared"]] {
        for linker in LINKERS {
            let flags = [mode, &["--export-all"]].concat();
            let failed =
                t.try_link(linker, std::slice::from_ref(&featureless), &flags, &t.path("tls-featureless.wasm"));
            assert!(!failed.ok(), "{mode:?} {linker:?}");
            for feature in ["bulk-memory", "atomics"] {
                let message = format!("'{feature}' feature must be used in order to use thread-local storage");
                assert!(failed.stderr.contains(&message), "{mode:?} {linker:?}: {}", failed.stderr);
            }
            for allow in ["--extra-features=atomics,bulk-memory", "--no-check-features"] {
                t.link(std::slice::from_ref(&featureless), &[&flags[..], &[allow]].concat(), linker);
            }
        }
    }
    let obj = t.assembled(
        "tls_minimal_features",
        &format!(
            "{TLS_FEATURE_SOURCE}\n.section .custom_section.target_features,\"\",@\n.int8 2\n.int8 43\n.int8 7\n\
             .ascii \"atomics\"\n.int8 43\n.int8 11\n.ascii \"bulk-memory\"\n"
        ),
        &[],
    );
    for mode in ["--pie", "--shared"] {
        let out = t.link(std::slice::from_ref(&obj), &[mode, "--export-all", "--import-memory"], Linker::Bald);
        let features = &custom_sections(&out)["target_features"];
        assert!(!features.windows(14).any(|w| w == b"extended-const"), "{mode}");
        for base in [0, 1000, 40000] {
            let imports =
                format!("{{env:{{memory:new WebAssembly.Memory({{initial:1}}),__memory_base:{base},__table_base:0}}}}");
            assert_eq!(
                execute_with(&out, "[e.get(), e.through_got(), e.__tls_base.value]", &imports),
                json!([42, 42, base]),
                "{mode} {base}"
            );
        }
    }
}
