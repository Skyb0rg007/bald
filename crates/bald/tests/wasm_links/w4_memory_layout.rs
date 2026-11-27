#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::Path;

use crate::harness::{W, differential_linkers, execute_with, leb, node_json, payload, run_command, sleb};
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::Linker;
use serde_json::json;

#[test]
fn imported_table_with_custom_base() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "table",
        "int twice(int n) { return n*2; } int (*volatile ptr)(int)=twice; int result(void) { return ptr(21); }",
        &[],
    );
    let inputs = [a];
    for base in [0, 1, 17] {
        let table_base = format!("--table-base={base}");
        t.compare_with(
            &inputs,
            &["--export=result", "--import-table", &table_base],
            "e.result()",
            json!(42),
            "{env:{__indirect_function_table:new WebAssembly.Table({element:'anyfunc',initial:32})}}",
        );
        t.compare_with(
            &inputs,
            &["--export=result", "--export-table", &table_base],
            "[e.result(),e.__indirect_function_table.length]",
            json!([42, base.max(1) + 1]),
            "{}",
        );
    }
    // Nothing uses a table here, so --import-table asks the host for none.
    let b = t.obj("no_table", "int plain(int n) { return n+1; }", &[]);
    for linker in LINKERS {
        let out = t.link(std::slice::from_ref(&b), &["--export=plain", "--import-table", "--table-base=3"], linker);
        assert_eq!(execute_with(&out, "WebAssembly.Module.imports(m).length", "{}"), 0, "{linker:?}");
    }
}

#[test]
fn memory_import_and_table_export() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "int value=42; int result(void) { return value; }", &[]);
    t.compare_with(
        &[a],
        &["--export=result", "--import-memory", "--export-table", "--growable-table"],
        "[e.result(), e.__indirect_function_table.grow(2), e.__indirect_function_table.length]",
        json!([42, 1, 3]),
        "{env:{memory:new WebAssembly.Memory({initial:2})}}",
    );
}

#[test]
fn stack_first_and_conditional_exports() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "a",
        "extern char __stack_low, __stack_high; int result(void) { return &__stack_high-&__stack_low; }",
        &[],
    );
    let flags = ["--stack-first", "-z", "stack-size=32768", "--export-if-defined=result", "--export-if-defined=absent"];
    t.compare_with(&[a], &flags, "[e.result(), 'absent' in e]", json!([32768, false]), "{}");
}

/// As in current wasm-ld, the stack comes first unless `--no-stack-first`
/// says otherwise, and the last of the two spellings wins.
#[test]
fn no_stack_first_and_option_order() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "layout",
        "extern char __stack_low, __stack_high;
         int value = 42;
         int data_address(void) { return (int)&value; }
         int stack_low(void) { return (int)&__stack_low; }
         int stack_high(void) { return (int)&__stack_high; }",
        &[],
    );
    let inputs = [a];
    let flags = ["--export=data_address", "--export=stack_low", "--export=stack_high", "-z", "stack-size=32768"];
    let expression = "[e.data_address(), e.stack_low(), e.stack_high()]";
    let cases: [(bool, &[&[&str]]); 2] = [
        (true, &[&[], &["--stack-first"], &["--no-stack-first", "--stack-first"]]),
        (false, &[&["--no-stack-first"], &["--stack-first", "--no-stack-first"]]),
    ];
    for (stack_first, variants) in cases {
        let reference = t.link(&inputs, &[&flags[..], variants[0]].concat(), Linker::Lld);
        let expected = execute_with(&reference, expression, "{}");
        let [data, low, high] = [0, 1, 2].map(|i| expected[i].as_i64().unwrap());
        assert_eq!(high - low, 32768);
        assert_eq!(data >= high, stack_first);
        let mut expected_bytes = None;
        for variant in variants {
            let out = t.link(&inputs, &[&flags[..], variant].concat(), Linker::Bald);
            assert_eq!(execute_with(&out, expression, "{}"), expected, "{variant:?}");
            let bytes = std::fs::read(&out).unwrap();
            assert_eq!(expected_bytes.get_or_insert_with(|| bytes.clone()), &bytes, "{variant:?}");
        }
    }
}

#[test]
fn memory64_data_function_pointers_and_stack() {
    let Some(t) = W::wide(&[]) else { return };
    let a = t.obj(
        "a",
        "extern long sum(long *); long value = 19, zero;
         long *volatile pointer = &value;
         long twice(long n) { return n*2; }
         long (*volatile fn)(long) = twice;
         __attribute__((constructor)) void init(void) { zero = 2; }
         long result(void) { long x[2] = {*pointer, zero}; return fn(sum(x)); }",
        &["--target=wasm64"],
    );
    let b = t.obj("b", "long sum(long *x) { return x[0] + x[1]; }", &["--target=wasm64"]);
    let inputs = [a, b];
    for extra in [&[][..], &["--strip-all", "--compress-relocations"], &["--stack-first"]] {
        let flags = [&["-mwasm64", "--export=result"], extra].concat();
        t.compare_on(&differential_linkers(true), &inputs, &flags, "Number(e.result())", json!(42), "{}");
    }
    // The standalone frontend requires the same explicit width as wasm-ld.
    let rejected = t.try_link(Linker::Bald, &inputs, &["--export=result"], &t.path("invalid.wasm"));
    assert!(!rejected.ok());
    assert!(rejected.stderr.contains("must specify -mwasm64"), "{}", rejected.stderr);
}

#[test]
fn memory64_pic_got_and_weak_symbols() {
    let Some(t) = W::wide(&[]) else { return };
    let obj = t.obj(
        "pic",
        "long data = 42;
         extern long absent(void) __attribute__((weak));
         extern long missing __attribute__((weak));
         long *address(void) { return &data; }
         long result(void) { return absent || &missing ? 0 : *address(); }",
        &["--target=wasm64", "-fPIC"],
    );
    t.compare_with(
        &[obj],
        &["-mwasm64", "--export=result", "--export=address", "--export=data"],
        "[Number(e.result()), e.address() === e.data.value]",
        json!([42, true]),
        "{}",
    );
}

#[test]
fn memory64_dynamic_got_preserves_high_bits() {
    let Some(t) = W::wide(&[]) else { return };
    let obj = t.obj(
        "got64",
        "extern long external; long *address(void) { return &external; }",
        &["--target=wasm64", "-fPIC"],
    );
    t.compare_with(
        &[obj],
        &["-mwasm64", "--unresolved-symbols=import-dynamic", "--export=address"],
        "Number(e.address())",
        json!(1099511627776u64),
        "{'GOT.mem':{external:new WebAssembly.Global({value:'i64',mutable:true},1099511627776n)}}",
    );
}

#[test]
fn memory64_full_thin_lto_and_archive() {
    let Some(t) = W::wide(&["llvm-ar"]) else { return };
    for mode in ["-flto", "-flto=thin"] {
        let caller = t.obj(
            "caller",
            "extern long helper(void); long result(void) { return helper(); }",
            &["--target=wasm64", mode],
        );
        let callee =
            t.obj("callee", "long value = 42; long helper(void) { return value; }", &["--target=wasm64", mode]);
        let archive = t.path("libhelper.a");
        let _ = std::fs::remove_file(&archive);
        let archive = t.archive("libhelper.a", &[callee]);
        t.compare_with(&[caller, archive], &["-mwasm64", "--export=result"], "Number(e.result())", json!(42), "{}");
    }
}

#[test]
fn memory64_shared_tls() {
    let Some(t) = W::wide(&[]) else { return };
    let obj = t.obj(
        "tls64",
        "_Thread_local volatile long value = 42;
         _Thread_local volatile long zero __attribute__((aligned(64)));
         long result(void) { return value + zero; }
         void set(long n) { value = n; zero = 1; }
         extern void __wasm_init_tls(void *);
         void reset(void *p) { __wasm_init_tls(p); }",
        &["--target=wasm64", "-matomics", "-mbulk-memory"],
    );
    let expression = "(() => {
        const first = e.result(); e.set(9n); e.reset(80000n);
        const fresh = e.result(); e.set(19n); e.reset(81024n);
        return [Number(first), Number(fresh), Number(e.result()),
            Number(e.__tls_align.value), e.__tls_size.value > 0n,
            e.memory.buffer instanceof SharedArrayBuffer];
    })()";
    for extra in [&[][..], &["--strip-all", "--compress-relocations"]] {
        let flags = [
            &[
                "-mwasm64",
                "--shared-memory",
                "--max-memory=262144",
                "--export=result",
                "--export=set",
                "--export=reset",
                "--export=__tls_size",
                "--export=__tls_align",
            ][..],
            extra,
        ]
        .concat();
        t.compare_with(std::slice::from_ref(&obj), &flags, expression, json!([42, 42, 42, 64, true, true]), "{}");
    }
}

#[test]
fn memory64_imported_memory() {
    let Some(t) = W::wide(&[]) else { return };
    let obj = t.obj("import64", "volatile long value = 42; long result(void) { return value; }", &["--target=wasm64"]);
    // A correctly typed memory from a tiny memory64 module, without the JS
    // Memory constructor's memory64 support.
    let imports = "{env: new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([\
                   0,97,115,109,1,0,0,0,5,4,1,5,2,4,7,10,1,6,109,101,109,111,114,121,2,0]))).exports}";
    let flags = ["-mwasm64", "--import-memory", "--max-memory=262144", "--export=result"];
    t.compare_with(&[obj], &flags, "Number(e.result())", json!(42), imports);
}

/// The data segments of `out` as (address, payload), each checked to be an
/// active memory-zero segment at an i64.const address.
fn data_segments(out: &Path) -> Vec<(i64, Vec<u8>)> {
    let data = payload(out, 11);
    let (count, mut cursor) = leb(&data, 0);
    (0..count)
        .map(|_| {
            let (flags, next) = leb(&data, cursor);
            assert_eq!(flags, 0);
            assert_eq!(data[next], 0x42);
            let (address, next) = sleb(&data, next + 1);
            assert_eq!(data[next], 0x0b);
            let (length, next) = leb(&data, next + 1);
            cursor = next + length as usize;
            (address, data[next..cursor].to_vec())
        })
        .collect()
}

#[test]
fn memory64_addresses_above_four_gib() {
    let Some(t) = W::wide(&[]) else { return };
    let obj = t.obj(
        "high",
        "long data = 42; long *ptr = &data; long *address(void) { return ptr; } long *direct(void) { return &data; }",
        &["--target=wasm64"],
    );
    for linker in LINKERS {
        let flags = ["-mwasm64", "--global-base=4294967552", "--export=address", "--export=direct"];
        let out = t.link(std::slice::from_ref(&obj), &flags, linker);
        // Validate without allocating a >4-GiB linear memory on the host.
        let js = "console.log(WebAssembly.validate(require('fs').readFileSync(process.argv[1])))";
        assert_eq!(node_json(&[], js, &[&out]), true, "{linker:?}");
        let segments = data_segments(&out);
        assert!(segments.iter().all(|(address, _)| *address >= 4294967552), "{linker:?}");
        let pointer = 4294967552u64.to_le_bytes();
        assert!(
            segments.iter().any(|(_, bytes)| bytes.windows(8).any(|w| w == pointer)),
            "{linker:?}: 64-bit pointer relocation must retain high address bits"
        );
    }
}

/// `R_WASM_MEMORY_ADDR_LOCREL_I32` holds a distance, so data above 4 GiB
/// must not trip the absolute-address range check.
#[test]
fn memory64_local_relative_above_four_gib() {
    let Some(t) = W::new() else { return };
    let obj = t.assembled(
        "locrel",
        ".section .data.x,\"\",@\n.globl x\n.p2align 3\nx:\n.int64 1\n.size x, 8\n\
         .section .data.rel,\"\",@\n.globl rel\n.p2align 2\nrel:\n.int32 x-.\n.size rel, 4\n\
         .functype run () -> (i64)\n.section .text.run,\"\",@\n.globl run\n.type run,@function\nrun:\n\
         .functype run () -> (i64)\ni64.const rel\nend_function\n",
        &["--target=wasm64"],
    );
    for linker in LINKERS {
        let flags = ["-mwasm64", "--export=run", "--global-base=4294967296", "--initial-memory=4295098368"];
        let out = t.link(std::slice::from_ref(&obj), &flags, linker);
        let bytes = &data_segments(&out)[0].1;
        if bytes[..8] == 1u64.to_le_bytes() {
            assert_eq!(bytes.len(), 12, "{linker:?}");
            assert_eq!(bytes[8..], (-8i32).to_le_bytes(), "{linker:?}");
        } else {
            assert_eq!(bytes.len(), 16, "{linker:?}");
            assert_eq!(bytes[..4], 8u32.to_le_bytes(), "{linker:?}");
        }
    }
}

#[test]
fn memory_width_mismatch_preserves_output() {
    let Some(t) = W::new() else { return };
    let narrow = t.obj("narrow", "int narrow(void) { return 42; }", &[]);
    let wide = t.obj("wide", "int wide(void) { return 42; }", &["--target=wasm64"]);
    let output = t.path("preserved.wasm");
    std::fs::write(&output, b"previous output").unwrap();
    let narrow_bc = t.obj("narrow_bc", "int a(void) { return 1; }", &["-flto"]);
    let wide_bc = t.obj("wide_bc", "int b(void) { return 2; }", &["-flto", "--target=wasm64"]);
    let cases: [Vec<&OsStr>; 4] = [
        vec![OsStr::new("-mwasm64"), narrow.as_os_str(), wide.as_os_str()],
        vec![OsStr::new("-mwasm32"), wide.as_os_str()],
        vec![OsStr::new("-m"), OsStr::new("wasm64"), narrow.as_os_str()],
        vec![OsStr::new("-mwasm64"), narrow_bc.as_os_str(), wide_bc.as_os_str()],
    ];
    for args in cases {
        let p = run_command(Linker::Bald.command().arg("--no-entry").args(&args).arg("-o").arg(&output));
        assert!(!p.ok(), "{args:?}");
        assert!(p.stderr.contains("memory width mismatch"), "{args:?}: {}", p.stderr);
        assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
    }
}
