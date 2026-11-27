#![cfg(target_os = "linux")]
use std::path::PathBuf;

use crate::harness::{W, execute_with, listing, node_json, payload};
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::Linker;
use bald_test_support_wasm_objects::parts;
use bald_test_support_wasm_objects::read_u;
use bald_test_support_wasm_objects::u;
use bald_test_support_wasm_objects::write;
use serde_json::{Value, json};

const FEATURES: &str = "
\t.section\t.custom_section.target_features,\"\",@
\t.int8\t2
\t.int8\t43
\t.int8\t11
\t.ascii\t\"bulk-memory\"
\t.int8\t43
\t.int8\t15
\t.ascii\t\"mutable-globals\"
";

/// WASI P3-style objects, as Clang 23 writes them for wasm32-wasip3: TLS
/// through `__wasm_get_tls_base`.
const TLS: &str = "
\t.functype\t__wasm_get_tls_base () -> (i32)
\t.section\t.text.get,\"\",@
\t.globl\tget
\t.type\tget,@function
get:
\t.functype\tget () -> (i32)
\t.local\ti32
\tcall\t__wasm_get_tls_base
\tlocal.tee\t0
\ti32.const\ttv@TLSREL
\ti32.add
\ti32.load\t0
\tlocal.get\t0
\ti32.const\ttz@TLSREL
\ti32.add
\ti32.load\t0
\ti32.add
\ti32.const\t0
\ti32.load\tword
\ti32.add
\tend_function
\t.section\t.text.bump,\"\",@
\t.globl\tbump
\t.type\tbump,@function
bump:
\t.functype\tbump () -> ()
\t.local\ti32
\tcall\t__wasm_get_tls_base
\ti32.const\ttv@TLSREL
\ti32.add
\tlocal.tee\t0
\tlocal.get\t0
\ti32.load\t0
\ti32.const\t1
\ti32.add
\ti32.store\t0
\tend_function
\t.section\t.tdata.tv,\"T\",@
\t.globl\ttv
\t.p2align\t2, 0x0
tv:
\t.int32\t5
\t.size\ttv, 4
\t.section\t.tbss.tz,\"T\",@
\t.globl\ttz
\t.p2align\t3, 0x0
tz:
\t.int64\t0
\t.size\ttz, 8
\t.section\t.data.word,\"\",@
\t.globl\tword
\t.p2align\t2, 0x0
word:
\t.int32\t11
\t.size\tword, 4
";

const LIBRARY: &str = "
\t.globaltype\tbase, i32
base:
\t.section\t.text.__wasm_get_tls_base,\"\",@
\t.globl\t__wasm_get_tls_base
\t.type\t__wasm_get_tls_base,@function
__wasm_get_tls_base:
\t.functype\t__wasm_get_tls_base () -> (i32)
\tglobal.get\tbase
\tend_function
\t.section\t.text.__wasm_set_tls_base,\"\",@
\t.globl\t__wasm_set_tls_base
\t.type\t__wasm_set_tls_base,@function
__wasm_set_tls_base:
\t.functype\t__wasm_set_tls_base (i32) -> ()
\tlocal.get\t0
\tglobal.set\tbase
\tend_function
";

const ABSOLUTE_WORD: &str = "i32.const\t0\n\ti32.load\tword";
const RELATIVE_WORD: &str = "global.get\t__memory_base\n\ti32.const\tword@MBREL\n\ti32.add\n\ti32.load\t0";
const MEMORY_BASE: &str = "\t.globaltype\t__memory_base, i32, immutable\n";

/// Assembles WASI P3-style code: TLS through `__wasm_get_tls_base`.
fn cooperative_object(t: &W, name: &str, source: &str, wide: bool) -> PathBuf {
    let mut source = source.to_owned();
    let mut features = FEATURES.to_owned();
    if wide {
        // Pointers are i64, the TLS base functions' values included.
        for (old, new) in [
            ("() -> (i32)\n\t.section\t.text.get", "() -> (i64)\n\t.section\t.text.get"),
            (".local\ti32", ".local\ti64"),
            ("i32.const\ttv@TLSREL\n\ti32.add", "i64.const\ttv@TLSREL\n\ti64.add"),
            ("i32.const\ttz@TLSREL\n\ti32.add", "i64.const\ttz@TLSREL\n\ti64.add"),
            ("i32.const\t0\n\ti32.load\tword", "i64.const\t0\n\ti32.load\tword"),
            (".globaltype\tbase, i32", ".globaltype\tbase, i64"),
            ("() -> (i32)\n\tglobal.get", "() -> (i64)\n\tglobal.get"),
            ("(i32) -> ()\n\tlocal.get", "(i64) -> ()\n\tlocal.get"),
        ] {
            source = source.replace(old, new);
        }
        features = features.replace(".int8\t2\n", ".int8\t3\n") + "\t.int8\t43\n\t.int8\t8\n\t.ascii\t\"memory64\"\n";
    }
    let target = if wide { "--target=wasm64-unknown-unknown" } else { "--target=wasm32-unknown-unknown" };
    t.compile(&format!("{name}.s"), &(source + &features), &[target])
}

const TLS_IMPORTS: &str = "(()=>{let base=-1; globalThis.tlsBase=()=>base; return {env:{\
                           __wasm_set_tls_base:v=>{base=v}, __wasm_get_tls_base:()=>base}}})()";
const HELPER_IMPORTS: [&str; 2] = ["env.__wasm_set_tls_base:function", "env.__wasm_get_tls_base:function"];

/// Clang 23 passes `--cooperative-threading` for wasm32-wasip3, whose objects
/// reach the TLS block through `__wasm_get_tls_base` instead of the
/// `__tls_base` global. As in wasm-ld 23: the module imports
/// `__wasm_set_tls_base` and `__wasm_get_tls_base`, first, unless an input
/// defines them; the TLS template is passive and the start function copies
/// it for the main thread, setting its base, while `__wasm_init_tls` does so
/// for each later thread; `__init_tls_base`, `__tls_size` and `__tls_align`
/// are kept for the embedder, and the table is exported. TLS needs
/// bulk-memory but not atomics.
#[test]
fn cooperative_threading() {
    let Some(t) = W::new() else { return };
    let tls = cooperative_object(&t, "coop_tls", TLS, false);
    let plain = t.obj("coop_plain", "int plain(int x){return x*3;}", &[]);
    let expression = "[tlsBase(), e.get(), (e.bump(), e.get()), (e.__wasm_init_tls(0x18000), tlsBase()), \
                      e.get(), e.__init_tls_base.value, e.__tls_size.value, e.__tls_align.value, \
                      typeof e.__indirect_function_table]";
    let flags = [
        "--cooperative-threading",
        "--export=get",
        "--export=bump",
        "--export=__wasm_init_tls",
        "--export=__init_tls_base",
        "--export=__tls_size",
        "--export=__tls_align",
    ];
    let results: Vec<_> = LINKERS
        .iter()
        .map(|&linker| {
            let out = t.link(std::slice::from_ref(&tls), &flags, linker);
            (execute_with(&out, expression, TLS_IMPORTS), listing(&out))
        })
        .collect();
    assert_eq!(results[0], results[1]);
    let (values, (imported, exported)) = &results[0];
    let values = values.as_array().unwrap();
    // tv is 5 and tz 0 in each thread's block; data holds 11.
    assert_eq!(values[1..5], [json!(16), json!(17), json!(0x18000), json!(16)]);
    assert_eq!(values[0], values[5]);
    assert_eq!(values[6..], [json!(16), json!(8), json!("object")]);
    assert_eq!(imported[..2], HELPER_IMPORTS);
    assert!(exported.iter().any(|name| name == "__indirect_function_table"));
    // Without TLS the functions are imported all the same, and the TLS
    // globals are 0.
    for linker in LINKERS {
        let flags = [
            "--cooperative-threading",
            "--export=plain",
            "--export=__init_tls_base",
            "--export=__tls_size",
            "--export=__tls_align",
        ];
        let out = t.link(std::slice::from_ref(&plain), &flags, linker);
        let expression = "[e.plain(2), e.__init_tls_base.value, e.__tls_size.value, e.__tls_align.value]";
        assert_eq!(execute_with(&out, expression, TLS_IMPORTS), json!([6, 0, 0, 0]), "{linker:?}");
        assert_eq!(listing(&out).0[..2], HELPER_IMPORTS, "{linker:?}");
    }
    // An input that defines them, as a C library does, is used instead, and
    // kept although only the linker's startup code calls the setter.
    let library = cooperative_object(&t, "coop_library", LIBRARY, false);
    for linker in LINKERS {
        let out = t.link(&[tls.clone(), library.clone()], &["--cooperative-threading", "--export=get"], linker);
        assert_eq!(execute_with(&out, "e.get()", "{}"), 16, "{linker:?}");
        assert!(listing(&out).0.is_empty(), "{linker:?}");
    }
    // Code using the __stack_pointer global cannot take part, and the mode
    // excludes shared memory.
    let stack =
        t.obj("coop_stack", "int big(int n){volatile char b[200]; for(int i=0;i<n;i++)b[i]=i; return b[n-1];}", &[]);
    let out = t.path("coop.wasm");
    for linker in LINKERS {
        let result =
            t.try_link(linker, std::slice::from_ref(&stack), &["--cooperative-threading", "--export=big"], &out);
        assert!(
            result
                .stderr
                .contains("object file uses globals for thread context, but --cooperative-threading was specified"),
            "{linker:?}: {}",
            result.stderr
        );
        let result =
            t.try_link(linker, std::slice::from_ref(&tls), &["--cooperative-threading", "--shared-memory"], &out);
        assert!(result.stderr.contains("--cooperative-threading is incompatible with --shared-memory"), "{linker:?}");
    }
    // PIC output: the TLS template is passive after the combined data, and
    // the start function sets __init_tls_base from __memory_base.
    let pic = cooperative_object(
        &t,
        "coop_tls_pic",
        &format!("{MEMORY_BASE}{}", TLS.replace(ABSOLUTE_WORD, RELATIVE_WORD)),
        false,
    );
    let loader = r#"const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));let base=-1;
const env={memory:new WebAssembly.Memory({initial:4}),__memory_base:65536,__table_base:1,
 __indirect_function_table:new WebAssembly.Table({initial:4,element:"anyfunc"}),
 __wasm_set_tls_base:v=>{base=v},__wasm_get_tls_base:()=>base};
const e=new WebAssembly.Instance(m,{env}).exports;const r=[base,e.get()];e.bump();r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(base,e.get(),WebAssembly.Module.imports(m).map(i=>i.name).filter(n=>n.includes("tls")));
console.log(JSON.stringify(r))"#;
    let flags = ["--shared", "--cooperative-threading", "--export=get", "--export=bump", "--export=__wasm_init_tls"];
    let results: Vec<Value> = LINKERS
        .iter()
        .map(|&linker| node_json(&[], loader, &[&t.link(std::slice::from_ref(&pic), &flags, linker)]))
        .collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].as_array().unwrap()[1..5], [json!(16), json!(17), json!(0x30000), json!(16)]);
    assert_eq!(results[0][5], json!(["__wasm_set_tls_base", "__wasm_get_tls_base"]));
}

#[test]
fn cooperative_tls_template_zero_transitions() {
    let Some(t) = W::new() else { return };
    let unrelated = cooperative_object(
        &t,
        "unrelated_passive",
        r#"
.globaltype __memory_base, i32, immutable
.functype unrelated_get () -> (i32)
.section .text.unrelated_get,"",@
.globl unrelated_get
unrelated_get:
.functype unrelated_get () -> (i32)
global.get __memory_base
i32.const unrelated@MBREL
i32.add
i32.load 0
end_function
.section .data.unrelated,"",@
unrelated:
.int32 19
.size unrelated, 4
"#,
        false,
    );
    // Make the unrelated segment passive.
    let rewritten: Vec<_> = parts(&unrelated)
        .into_iter()
        .map(|(kind, data)| {
            if kind != 11 {
                return (kind, data);
            }
            let (count, pos) = read_u(&data, 0);
            assert_eq!(count, 1);
            let (flag, pos) = read_u(&data, pos);
            assert_eq!(flag, 0);
            let (_, pos) = read_u(&data, pos + 1);
            assert_eq!(data[pos], 11);
            (kind, [u(1), u(1), data[pos + 1..].to_vec()].concat())
        })
        .collect();
    write(&unrelated, &rewritten);
    assert_eq!(payload(&unrelated, 11)[..2], [1, 1]);
    let loader = r#"const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
let base=-1; const memory=new WebAssembly.Memory({initial:4});
new Uint8Array(memory.buffer).fill(0x55);
const env={memory,__memory_base:65536,__table_base:1,
 __indirect_function_table:new WebAssembly.Table({initial:4,element:'anyfunc'}),
 __wasm_set_tls_base:v=>{base=v},__wasm_get_tls_base:()=>base};
const e=new WebAssembly.Instance(m,{env}).exports;
const r=[e.get()];e.bump();r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(e.get());
r.push(e.unrelated_get());console.log(JSON.stringify(r));"#;
    let flags = [
        "--shared",
        "--cooperative-threading",
        "--export=get",
        "--export=bump",
        "--export=__wasm_init_tls",
        "--export=unrelated_get",
    ];
    for value in [5, 0, 7, 0] {
        let source = TLS.replace(".int32\t5", &format!(".int32\t{value}")).replace(ABSOLUTE_WORD, RELATIVE_WORD);
        let obj = cooperative_object(&t, "edit_template", &format!("{MEMORY_BASE}{source}"), false);
        for linker in LINKERS {
            let out = t.link(&[unrelated.clone(), obj.clone()], &flags, linker);
            assert_eq!(
                node_json(&[], loader, &[&out]),
                json!([value + 11, value + 12, value + 11, value + 11, 19]),
                "{linker:?} {value}"
            );
        }
    }
}

/// wasm-ld 23 gives the TLS base functions i32 values in wasm64 output too,
/// so it rejects objects that use i64 pointers for them, and Clang 23's
/// wasm64-wasip3 objects, which declare i32 but use i64, make it write an
/// invalid module. Bald gives them pointer-width values and reports a
/// declaration of any other type.
#[test]
fn cooperative_threading_wasm64() {
    let Some(t) = W::wide(&[]) else { return };
    let tls = cooperative_object(&t, "coop_tls64", TLS, true);
    let imports = "(()=>{let base=-1n; globalThis.tlsBase=()=>base; return {env:{\
                   __wasm_set_tls_base:v=>{base=v}, __wasm_get_tls_base:()=>base}}})()";
    let flags = [
        "-mwasm64",
        "--cooperative-threading",
        "--export=get",
        "--export=bump",
        "--export=__wasm_init_tls",
        "--export=__init_tls_base",
        "--export=__tls_size",
        "--export=__tls_align",
    ];
    let out = t.link(std::slice::from_ref(&tls), &flags, Linker::Bald);
    let expression = "[tlsBase(), e.get(), (e.bump(), e.get()), (e.__wasm_init_tls(0x18000n), tlsBase()), \
                      e.get(), e.__init_tls_base.value, e.__tls_size.value, e.__tls_align.value].map(String)";
    let values = execute_with(&out, expression, imports);
    assert_eq!(values.as_array().unwrap()[1..5], [json!("16"), json!("17"), json!(0x18000.to_string()), json!("16")]);
    assert_eq!(values[0], values[5]);
    assert_eq!(values.as_array().unwrap()[6..], [json!("16"), json!("8")]);
    let library = cooperative_object(&t, "coop_library64", LIBRARY, true);
    let out = t.link(&[tls.clone(), library], &["-mwasm64", "--cooperative-threading", "--export=get"], Linker::Bald);
    assert_eq!(execute_with(&out, "e.get()", "{}"), 16);
    let rejected = t.path("lld.wasm");
    let result = t.try_link(Linker::Lld, &[tls], &["-mwasm64", "--cooperative-threading", "--export=get"], &rejected);
    assert!(result.stderr.contains("function signature mismatch: __wasm_get_tls_base"), "{}", result.stderr);
    let narrow = t.compile(
        "coop_narrow.s",
        "\t.functype\t__wasm_get_tls_base () -> (i32)\n\t.section\t.text.get,\"\",@\n\
         \t.globl\tget\n\t.type\tget,@function\nget:\n\t.functype\tget () -> (i32)\n\
         \tcall\t__wasm_get_tls_base\n\tend_function\n",
        &["--target=wasm64-unknown-unknown"],
    );
    let result = t.try_link(
        Linker::Bald,
        &[narrow],
        &["-mwasm64", "--cooperative-threading", "--export=get"],
        &t.path("coop.wasm"),
    );
    assert!(
        result.stderr.contains(
            "function signature mismatch: __wasm_get_tls_base\n>>> defined as () -> i64 in <internal>\n\
             >>> defined as () -> i32 in"
        ),
        "{}",
        result.stderr
    );
}
