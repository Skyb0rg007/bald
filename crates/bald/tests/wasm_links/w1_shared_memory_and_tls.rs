//! Shared memory initialization, thread-local storage templates and
//! instances, concurrent workers and the features shared and mutable
//! imports need, against wasm-ld.

use crate::harness::{W, argv, execute_flags, execute_with, memory64_node_flags, node, tool};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;

const BALD: Linker = Linker::Bald;
const THREADS: &[&str] = &["-matomics", "-mbulk-memory"];

#[test]
fn shared_memory_initializes_once() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "shared",
        "volatile int initialized = 42, zero;
         int get(void) { return initialized + zero; }
         void set(int x) { initialized = x; zero = 3; }",
        THREADS,
    );
    for extra in [&[][..], &["--strip-all", "--compress-relocations"]] {
        let flags = [
            &["--shared-memory", "--import-memory", "--export=get", "--export=set"][..],
            &["--initial-memory=131072", "--max-memory=262144"],
            extra,
        ]
        .concat();
        t.compare_with(
            &[&obj],
            &flags,
            "(() => {
                const first = e.get(); e.set(96);
                const other = new WebAssembly.Instance(m, {env: {memory}}).exports;
                return [first, other.get(), e.get(), memory.buffer instanceof SharedArrayBuffer];
            })()",
            json!([42, 99, 99, true]),
            "{env: {memory: globalThis.memory = new WebAssembly.Memory({initial:2, maximum:4, shared:true})}}",
        );
    }
}

#[test]
fn shared_tls_allocations_and_template_reuse() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "tls",
        "_Thread_local volatile int value = 42;
         _Thread_local volatile int zero __attribute__((aligned(64)));
         int get(void) { return value + zero; }
         void set(int n) { value = n; zero = 1; }
         int *address(void) { return (int *)&zero; }
         extern void __wasm_init_tls(void *);
         void reset(void *p) { __wasm_init_tls(p); }",
        THREADS,
    );
    let flags = [
        "--shared-memory",
        "--import-memory",
        "--export=get",
        "--export=set",
        "--export=address",
        "--export=reset",
        "--export=__wasm_init_tls",
        "--export=__tls_base",
        "--export=__tls_size",
        "--export=__tls_align",
        "--initial-memory=262144",
        "--max-memory=524288",
    ];
    t.compare_with(
        &[&obj],
        &flags,
        "(() => {
            const first = e.get(); e.set(9);
            const other = new WebAssembly.Instance(m, {env: {memory}}).exports;
            new Uint8Array(memory.buffer, 131072, 1024).fill(255);
            other.reset(131072);
            const fresh = other.get(); other.set(19);
            e.__wasm_init_tls(196608);
            const freshAgain = e.get(); e.set(29);
            const isolated = [e.get(), other.get()];
            other.reset(131072);
            return [first, fresh, freshAgain, ...isolated, other.get(),
                e.__tls_base.value, other.__tls_base.value, e.__tls_align.value,
                e.__tls_size.value > 0, e.address() % 64, other.address() % 64];
        })()",
        json!([42, 42, 42, 30, 20, 42, 196608, 131072, 64, true, 0, 0]),
        "{env: {memory: globalThis.memory = new WebAssembly.Memory({initial:4, maximum:8, shared:true})}}",
    );
}

#[test]
fn dynamic_local_tls() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    for wide in [false, true] {
        let node_flags = if wide { memory64_node_flags() } else { &[] };
        let mut flags = vec!["-g", "-fPIC", "-fvisibility=default", "-matomics", "-mbulk-memory"];
        if wide {
            flags.push("--target=wasm64");
        }
        let obj = t.obj(
            "dynamic_tls",
            "_Thread_local volatile int value=42;
             _Thread_local volatile int zero __attribute__((aligned(64)));
             __attribute__((visibility(\"hidden\"))) volatile int normal=7;
             __attribute__((visibility(\"hidden\"))) volatile int *volatile pointer=&normal;
             _Thread_local volatile int *tls_pointer=&normal;
             int through_tls(void){return *tls_pointer;}
             int get(void){return value+zero;}
             void set(int n){value=n;zero=1;}
             int ordinary(void){return *pointer;}
             void mutate(void){normal=19;}",
            &flags,
        );
        // The loader applies data fixups before allowing application calls.
        let expression = "(e.__wasm_apply_data_relocs(),(()=>{
            const first=e.get();e.set(9);e.mutate();
            const other=new WebAssembly.Instance(m,imports(4096)).exports;
            other.__wasm_apply_data_relocs();other.__wasm_init_tls(ptr(131072));
            const fresh=other.get();other.set(19);
            const separate=new WebAssembly.Instance(m,imports(8192)).exports;
            separate.__wasm_apply_data_relocs();
            separate.__wasm_init_tls(ptr(200704));
            e.__wasm_init_tls(ptr(196608));
            return [first,fresh,e.get(),other.get(),separate.get(),
                e.ordinary(),other.ordinary(),separate.ordinary(),
                e.through_tls(),other.through_tls(),separate.through_tls(),
                Number(e.__tls_base.value),Number(other.__tls_base.value),
                Number(e.__tls_align.value),e.__tls_size.value>0,
                new DataView(memory.buffer).getInt32(196608+Number(e.value.value),true),Number(e.zero.value)%64];
        })())";
        let imports = "(()=>{
            globalThis.ptr=n=>WIDE?BigInt(n):n;
            globalThis.memory=new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
              0,97,115,109,1,0,0,0,5,4,1,LIMITS,4,8,7,10,1,6,109,101,109,111,114,121,2,0
            ]))).exports.memory;
            globalThis.table=new WebAssembly.Table({initial:128,element:'anyfunc'});
            globalThis.imports=base=>({env:{memory,__indirect_function_table:table,
              __memory_base:ptr(base),__table_base:ptr(1),__table_base32:1,
              __stack_pointer:new WebAssembly.Global({value:WIDE?'i64':'i32',mutable:true},ptr(250000))}});
            return imports(4096);
        })()"
            .replace("WIDE", if wide { "true" } else { "false" })
            .replace("LIMITS", if wide { "7" } else { "3" });
        for linker in LINKERS {
            for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
                for extra in [&[][..], &["--strip-all", "--compress-relocations"]] {
                    let mut flags = vec![
                        "--shared",
                        "--shared-memory",
                        "--max-memory=524288",
                        "--export=__wasm_init_tls",
                        "--export=__tls_base",
                        "--export=__tls_size",
                        "--export=__tls_align",
                    ];
                    if wide {
                        flags.push("-mwasm64");
                    }
                    flags.extend(extra);
                    let out = t.link(&[&input], &flags, linker);
                    assert_eq!(
                        execute_flags(node_flags, &out, expression, &imports),
                        json!([42, 42, 42, 20, 42, 19, 19, 7, 19, 19, 7, 196608, 131072, 64, true, 42, 0]),
                        "{wide} {linker:?} {extra:?}"
                    );
                    if extra.is_empty() {
                        for (name, offset) in [("value", 0), ("zero", 64)] {
                            let dump = tool("llvm-dwarfdump", &argv(&[&format!("--name={name}"), &out])).stdout;
                            assert!(
                                dump.contains(&format!("DW_OP_addr 0x{offset:x},")),
                                "{wide} {linker:?} {name}: {dump}"
                            );
                            assert!(dump.contains("DW_OP_WASM_location"), "{dump}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn shared_memory_concurrent_workers() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "workers",
        "int counter = 7;
         int increment(void) { return __atomic_add_fetch(&counter, 1, __ATOMIC_SEQ_CST); }
         int get(void) { return __atomic_load_n(&counter, __ATOMIC_SEQ_CST); }",
        THREADS,
    );
    let js = r"
        const {Worker} = require('worker_threads');
        const module = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
        const memory = new WebAssembly.Memory({initial:2, maximum:4, shared:true});
        const gate = new SharedArrayBuffer(4);
        const timeout = setTimeout(() => { console.error('worker timeout'); process.exit(1); }, 30000);
        const workers = Array.from({length:4}, () => new Worker(`
            const {workerData:d,parentPort:p} = require('worker_threads');
            const gate = new Int32Array(d.gate);
            p.postMessage('ready'); Atomics.wait(gate, 0, 0);
            const e = new WebAssembly.Instance(d.module, {env:{memory:d.memory}}).exports;
            for (let i=0;i<1000;i++) e.increment();
            p.postMessage('done');
        `, {eval:true,workerData:{module,memory,gate}}));
        let ready=0, done=0;
        for (const w of workers) {
            w.on('error', error => { console.error(error); process.exit(1); });
            w.on('message', message => {
                if (message === 'ready' && ++ready === workers.length) {
                    Atomics.store(new Int32Array(gate),0,1); Atomics.notify(new Int32Array(gate),0);
                }
                if (message === 'done' && ++done === workers.length) {
                    const e = new WebAssembly.Instance(module,{env:{memory}}).exports;
                    console.log(e.get()); clearTimeout(timeout);
                }
            });
        }
    ";
    for linker in LINKERS {
        let flags = [
            "--shared-memory",
            "--import-memory",
            "--export=increment",
            "--export=get",
            "--initial-memory=131072",
            "--max-memory=262144",
        ];
        let out = t.link(&[&obj], &flags, linker);
        assert_eq!(node(&[], js, &[&out]).trim(), "4007", "{linker:?}");
    }
}

#[test]
fn shared_memory_empty_tls_and_feature_errors() {
    let Some(t) = W::new() else { return };
    let plain = t.obj("plain", "int get(void) { return 42; }", &[]);
    let out = t.path("preserved.wasm");
    std::fs::write(&out, b"previous output").unwrap();
    let p = t.run(BALD, &argv(&[&"--no-entry", &"--shared-memory", &"--export=get", &plain, &"-o", &out]));
    assert!(!p.ok());
    assert!(p.stderr.contains("--shared-memory"), "{}", p.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), b"previous output");
    let obj = t.obj("empty_tls", "_Thread_local int unused = 42; int get(void) { return 42; }", THREADS);
    let flags = [
        "--shared-memory",
        "--initial-memory=131072",
        "--max-memory=131072",
        "--export=get",
        "--export=__wasm_init_tls",
        "--export=__tls_size",
        "--export=__tls_align",
    ];
    t.compare_with(
        &[&obj],
        &flags,
        "[e.get(), e.__wasm_init_tls(80000) === undefined, e.__tls_size.value, e.__tls_align.value, \
         e.memory.buffer instanceof SharedArrayBuffer]",
        json!([42, true, 0, 0, true]),
        "{}",
    );
    let out = t.link(&[&obj], &["--shared-memory", "--no-growable-memory", "--export=get"], BALD);
    let grows =
        execute_with(&out, "(() => { try { e.memory.grow(1); return false; } catch (_) { return true; } })()", "{}");
    assert_eq!(grows, json!(true));
}

/// As in wasm-ld, without mutable-globals no mutable global may be
/// imported or exported; `--extra-features` or `--no-check-features` allow
/// it.
#[test]
fn mutable_global_imports_and_exports_need_the_feature() {
    let Some(t) = W::new() else { return };
    let imported = t.assembled(
        "mutable_import",
        ".globaltype foo, i32\n.globl get\nget:\n  .functype get () -> (i32)\n  global.get foo\n  end_function\n\
         .import_module foo, env\n.import_name foo, foo\n",
        &[],
    );
    let exported =
        t.obj("mutable_export", "void g(int *); int f(void) { int x[4]; g(x); return x[0]; }", &["-mcpu=mvp"]);
    for (obj, flags, message) in [
        (&imported, &["--export=get"][..], "mutable global imported"),
        (&exported, &["--export=f", "--export=__stack_pointer", "--allow-undefined"], "mutable global exported"),
    ] {
        for linker in LINKERS {
            let mut args = argv(&[&"--no-entry"]);
            args.extend(flags.iter().map(Into::into));
            args.extend(argv(&[obj, &"-o", &t.path("mutable.wasm")]));
            let p = t.run(linker, &args);
            assert!(!p.ok(), "{linker:?}");
            let expected = format!("{message} but 'mutable-globals' feature not present in inputs");
            assert!(p.stderr.contains(&expected), "{linker:?}: {}", p.stderr);
            for allow in ["--extra-features=mutable-globals", "--no-check-features"] {
                t.link(&[obj], &[flags, &[allow]].concat(), linker);
            }
        }
    }
}

#[test]
fn shared_memory_assembly_feature_policy() {
    let Some(t) = W::new() else { return };
    let source = "\n.globl helper\nhelper:\n  .functype helper () -> (i32)\n  i32.const 42\n  end_function\n";
    let helper = t.assembled("helper", source, &[]);
    let caller = t.obj("caller", "extern int helper(void); int get(void) { return helper(); }", THREADS);
    t.compare_with(&[&caller, &helper], &["--shared-memory", "--export=get"], "e.get()", json!(42), "{}");
    // A disallowed shared-mem policy must still reject the combined link.
    let disallowing = format!(
        "{source}\n.section .custom_section.target_features,\"\",@\n.int8 1\n.int8 45\n.int8 10\n.ascii \"shared-mem\"\n"
    );
    let helper = t.assembled("helper", &disallowing, &[]);
    for linker in LINKERS {
        let p = t.run(
            linker,
            &argv(&[&"--no-entry", &"--shared-memory", &"--export=get", &caller, &helper, &"-o", &t.path("bad.wasm")]),
        );
        assert!(!p.ok(), "{linker:?}");
        assert!(p.stderr.contains("disallowed"), "{linker:?}: {}", p.stderr);
    }
}

#[test]
fn shared_memory_tls_lto() {
    let Some(t) = W::new() else { return };
    for mode in ["-flto", "-flto=thin"] {
        let obj = t.obj(
            "tls_lto",
            "_Thread_local volatile int x = 42; int get(void) { return x; }",
            &[THREADS, &[mode]].concat(),
        );
        t.compare_with(
            &[&obj],
            &["--shared-memory", "--export=get", "--export=__wasm_init_tls"],
            "[e.get(), (e.__wasm_init_tls(80000), e.get())]",
            json!([42, 42]),
            "{}",
        );
    }
}
