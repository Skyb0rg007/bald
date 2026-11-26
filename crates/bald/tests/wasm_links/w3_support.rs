//! C and assembly objects compiled by clang, linked by bald or the
//! reference wasm-ld, and run under Node, for the `w3_` modules.
#![cfg(target_os = "linux")]

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_wasm_objects::{Linker, node_runs_wasm64, read_u};
use bald_test_support_wasm_reader::function_names;
use serde_json::Value;
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// A finished command: its exit code (None when killed), stdout and stderr.
pub(crate) struct Out {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub(crate) fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// Did the command fail with an error exit, rather than crash?
    pub(crate) fn failed(&self) -> bool {
        self.code.is_some_and(|code| code > 0)
    }
}

pub(crate) fn run_command(command: &mut Command) -> Out {
    let output = command.env("LLVM_DISABLE_SYMBOLIZATION", "1").output().unwrap();
    Out {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Runs `command`, which must succeed.
pub(crate) fn run_ok(command: &mut Command) -> Out {
    let shown = format!("{command:?}");
    let out = run_command(command);
    assert!(out.ok(), "{shown}:\n{}\n{}", out.stdout, out.stderr);
    out
}

/// Runs `program` with `args`, which must succeed.
pub(crate) fn tool(program: &str, args: &[&str]) -> Out {
    run_ok(Command::new(program).args(args))
}

pub(crate) fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A JS function expression that calls `f` and returns "trap" when it traps.
pub(crate) const TRAP_OR: &str =
    "(f=>{try{return f()}catch(x){return x instanceof WebAssembly.RuntimeError?\"trap\":String(x)}})";

/// The memory widths to run: wasm32, then memory64 where Node runs it.
pub(crate) fn widths() -> Vec<bool> {
    if node_runs_wasm64() { vec![false, true] } else { vec![false] }
}

/// The major version of `tool --version` (LLD or clang).
fn llvm_major(tool: &str) -> u32 {
    let text = run_ok(Command::new(tool).arg("--version")).stdout;
    let at = text.find("LLD ").map(|i| i + 4).or_else(|| text.find("clang version ").map(|i| i + 14)).unwrap();
    text[at..].split('.').next().unwrap().parse().unwrap()
}

pub(crate) fn clang_major() -> u32 {
    static MAJOR: OnceLock<u32> = OnceLock::new();
    *MAJOR.get_or_init(|| llvm_major("clang"))
}

pub(crate) fn lld_major() -> u32 {
    static MAJOR: OnceLock<u32> = OnceLock::new();
    *MAJOR.get_or_init(|| llvm_major(reference_lld_path(Flavor::WasmLd).to_str().unwrap()))
}

/// The linkers whose wasm32 or wasm64 output a test can compare. LLVM 19
/// made wasm64 indirect function tables 64-bit in clang and wasm-ld
/// together. An older clang still wraps call_indirect indices to i32, so the
/// reference wasm-ld turns its objects into invalid wasm64 modules.
pub(crate) fn linkers(wide: bool) -> Vec<Linker> {
    if wide && clang_major() < 19 { vec![Linker::Bald] } else { vec![Linker::Bald, Linker::Lld] }
}

pub(crate) fn wide_target(wide: bool) -> &'static [&'static str] {
    if wide { &["--target=wasm64"] } else { &[] }
}

pub(crate) fn wide_flag(wide: bool) -> &'static [&'static str] {
    if wide { &["-mwasm64"] } else { &[] }
}

/// The sorted names in `path`'s `name` function subsection.
pub(crate) fn sorted_function_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = function_names(&std::fs::read(path).unwrap()).into_iter().map(|(_, n)| n).collect();
    names.sort();
    names
}

/// The `name` function subsection of `path`, by function index.
pub(crate) fn names_by_index(path: &Path) -> std::collections::HashMap<u64, String> {
    function_names(&std::fs::read(path).unwrap()).into_iter().collect()
}

/// The sorted files of `dir` whose names start with `prefix` and end with
/// `suffix`.
pub(crate) fn files(dir: &Path, prefix: &str, suffix: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with(prefix) && name.ends_with(suffix)
        })
        .collect();
    found.sort();
    found
}

/// How many `--time-trace` events of `trace` are named `name`.
pub(crate) fn trace_events(trace: &Path, name: &str) -> usize {
    let events: Value = serde_json::from_str(&std::fs::read_to_string(trace).unwrap()).unwrap();
    events["traceEvents"].as_array().unwrap().iter().filter(|event| event["name"] == name).count()
}

/// `(id, payload)` of each section of the module `data`.
pub(crate) fn wasm_sections(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut pos = 8;
    let mut out = Vec::new();
    while pos < data.len() {
        let (size, start) = read_u(data, pos + 1);
        out.push((data[pos], &data[start..start + size as usize]));
        pos = start + size as usize;
    }
    out
}

/// The kind of the import at `pos` and the position after it.
fn skip_import(payload: &[u8], mut pos: usize) -> (u8, usize) {
    for _ in 0..2 {
        let (length, next) = read_u(payload, pos);
        pos = next + length as usize;
    }
    let kind = payload[pos];
    pos += 1;
    match kind {
        0 => pos = read_u(payload, pos).1,
        1 | 2 => {
            pos += usize::from(kind == 1);
            let (flags, next) = read_u(payload, pos);
            pos = next;
            for _ in 0..if flags & 1 != 0 { 2 } else { 1 } {
                pos = read_u(payload, pos).1;
            }
            if kind == 2 && flags & 8 != 0 {
                pos = read_u(payload, pos).1;
            }
        }
        3 => pos += 2,
        4 => pos = read_u(payload, pos + 1).1,
        _ => panic!("import kind {kind}"),
    }
    (kind, pos)
}

/// Is the shared module's imported `__indirect_function_table` 64-bit?
fn indirect_table_is_64(path: &Path) -> bool {
    let data = std::fs::read(path).unwrap();
    for (kind, payload) in wasm_sections(&data) {
        if kind != 2 {
            continue;
        }
        let (count, mut pos) = read_u(payload, 0);
        for _ in 0..count {
            let mut entry = pos;
            let mut field = &payload[..0];
            for _ in 0..2 {
                let (length, next) = read_u(payload, entry);
                field = &payload[next..next + length as usize];
                entry = next + length as usize;
            }
            if payload[entry] == 1 && field == b"__indirect_function_table" {
                assert_eq!(payload[entry + 1], 0x70);
                return read_u(payload, entry + 2).0 & 4 != 0;
            }
            pos = skip_import(payload, pos).1;
        }
    }
    false
}

/// How Node takes an imported wasm64 memory: the descriptor property
/// (`address` in newer engines, `index` in older ones) and the initial size.
fn memory64_descriptor() -> &'static (String, String) {
    static DESCRIPTOR: OnceLock<(String, String)> = OnceLock::new();
    DESCRIPTOR.get_or_init(|| {
        let js = "const module = new WebAssembly.Module(Uint8Array.from([\
            0,97,115,109,1,0,0,0,2,15,1,3,101,110,118,6,109,101,109,111,114,121,2,4,1]));\
            for (const property of ['address', 'index']) { for (const initial of [4n, 4]) { try {\
            const memory = new WebAssembly.Memory({initial, [property]:'i64'});\
            new WebAssembly.Instance(module, {env:{memory}});\
            console.log(JSON.stringify([property, typeof initial === 'bigint' ? '4n' : '4'])); process.exit(0);\
            } catch (_) {} } } throw Error('Node cannot instantiate imported wasm64 memory');";
        let value: Value = serde_json::from_str(&run_ok(Command::new("node").arg("-e").arg(js)).stdout).unwrap();
        (value[0].as_str().unwrap().to_owned(), value[1].as_str().unwrap().to_owned())
    })
}

/// A scratch directory of C and assembly objects.
pub(crate) struct W {
    dir: tempfile::TempDir,
    partials: Cell<u32>,
}

impl W {
    /// A scratch directory when clang, llvm-ar, Node, `tools` and the
    /// reference wasm-ld exist.
    pub(crate) fn with(tools: &[&str]) -> Option<W> {
        for tool in ["clang", "llvm-ar", "node"].iter().chain(tools) {
            if !available(tool) {
                eprintln!("skipping: {tool} not available");
                return None;
            }
        }
        if !reference_lld_path(Flavor::WasmLd).exists() {
            eprintln!("skipping: reference wasm-ld not available");
            return None;
        }
        Some(W { dir: tempfile::Builder::new().prefix("bald-wasm-test-").tempdir().unwrap(), partials: Cell::new(0) })
    }

    pub(crate) fn new() -> Option<W> {
        W::with(&[])
    }

    pub(crate) fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Compiles C `source` into `name.o` at -O1 with function and data
    /// sections, then `flags` (which may override the wasm32 target).
    pub(crate) fn obj(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let c = self.path(&format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let o = c.with_extension("o");
        run_ok(
            Command::new("clang")
                .args(["--target=wasm32-unknown-unknown", "-O1", "-ffunction-sections", "-fdata-sections", "-c"])
                .arg(&c)
                .arg("-o")
                .arg(&o)
                .args(flags),
        );
        o
    }

    /// Assembles `source` into `name.o` for wasm32, then `flags`.
    pub(crate) fn assembled(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let s = self.path(&format!("{name}.s"));
        std::fs::write(&s, source).unwrap();
        let o = s.with_extension("o");
        run_ok(Command::new("clang").arg("--target=wasm32").args(flags).arg("-c").arg(&s).arg("-o").arg(&o));
        o
    }

    /// Archives `members` into a fresh `name` with `llvm-ar rcs`.
    pub(crate) fn archive(&self, name: &str, members: &[&PathBuf]) -> PathBuf {
        let path = self.path(name);
        let _ = std::fs::remove_file(&path);
        run_ok(Command::new("llvm-ar").arg("rcs").arg(&path).args(members));
        path
    }

    /// Runs `linker` with `args`.
    pub(crate) fn run(&self, linker: Linker, args: &[&str]) -> Out {
        run_command(linker.command().args(args))
    }

    /// Runs `linker` with `args`, which must succeed.
    pub(crate) fn run_ok(&self, linker: Linker, args: &[&str]) -> Out {
        run_ok(linker.command().args(args))
    }

    /// Links `objects` after `flags` into `bald.wasm` or `lld.wasm`.
    pub(crate) fn link(&self, objects: &[&PathBuf], flags: &[&str], linker: Linker) -> PathBuf {
        let out = self.path(if linker == Linker::Bald { "bald.wasm" } else { "lld.wasm" });
        run_ok(linker.command().arg("--no-entry").args(flags).args(objects).arg("-o").arg(&out));
        out
    }

    /// Partially links `objects` after `flags` into a new `partialN.o`.
    pub(crate) fn partial(&self, objects: &[&PathBuf], flags: &[&str], linker: Linker) -> PathBuf {
        let index = self.partials.get();
        self.partials.set(index + 1);
        let out = self.path(&format!("partial{index}.o"));
        run_ok(linker.command().arg("-r").args(flags).args(objects).arg("-o").arg(&out));
        out
    }

    /// Validates and instantiates `path` and returns the JSON value of
    /// `expression`, which sees the module as `m` and exports as `e`.
    pub(crate) fn execute(&self, path: &Path, expression: &str) -> Value {
        self.execute_with(path, expression, "{}")
    }

    pub(crate) fn execute_with(&self, path: &Path, expression: &str, imports: &str) -> Value {
        let js = format!(
            "const fs = require('fs'); const bytes = fs.readFileSync(process.argv[1]);\
             if (!WebAssembly.validate(bytes)) throw Error('invalid module');\
             const m = new WebAssembly.Module(bytes);\
             const e = new WebAssembly.Instance(m, {imports}).exports;\
             console.log(JSON.stringify({expression}));"
        );
        serde_json::from_str(&run_ok(Command::new("node").arg("-e").arg(js).arg(path)).stdout).unwrap()
    }

    /// Links with bald and wasm-ld, and each output's `expression` must be
    /// `expected`.
    pub(crate) fn compare(&self, objects: &[&PathBuf], flags: &[&str], expression: &str, expected: Value) {
        self.compare_with(objects, flags, expression, expected, "{}");
    }

    pub(crate) fn compare_with(
        &self,
        objects: &[&PathBuf],
        flags: &[&str],
        expression: &str,
        expected: Value,
        imports: &str,
    ) {
        for linker in [Linker::Bald, Linker::Lld] {
            let out = self.link(objects, flags, linker);
            assert_eq!(self.execute_with(&out, expression, imports), expected, "{linker:?} {flags:?}");
        }
    }

    /// Loads the shared module `path` twice, as `a` at memory base 4096 and
    /// table base 16 and as `b` at 8192 and 32, sharing one memory and table
    /// with a host `callback`, and returns the JSON value of `expression`.
    pub(crate) fn shared_execute(&self, path: &Path, expression: &str, memory64: bool) -> Value {
        self.shared_execute_with(path, expression, "{}", memory64, 0)
    }

    pub(crate) fn shared_execute_with(
        &self,
        path: &Path,
        expression: &str,
        overrides: &str,
        memory64: bool,
        initial_fill: u8,
    ) -> Value {
        let saved = self.path("side-module.wasm");
        std::fs::copy(path, &saved).unwrap();
        let helper = self.obj("host_callback", "int callback(int x) { return x*2; }", &[]);
        let host = self.link(&[&helper], &["--export=callback"], Linker::Lld);
        let (property, initial) = memory64_descriptor();
        let table64 = indirect_table_is_64(&saved);
        let table_initial = if initial.ends_with('n') { "128n" } else { "128" };
        let js = format!(
            "const fs = require('fs');\
const host = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;\
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));\
const wide={memory64}, ptr=n=>wide?BigInt(n):n, type=wide?'i64':'i32';\
const memory = new WebAssembly.Memory({{initial:wide?{initial}:4,...(wide?{{{property}:'i64'}}:{{}})}});\
new Uint8Array(memory.buffer).fill({initial_fill});\
const tableWide={table64}, tableIndex=n=>tableWide?BigInt(n):n;\
const table = new WebAssembly.Table({{initial:tableWide?{table_initial}:128, element:'anyfunc',...(tableWide?{{{property}:'i64'}}:{{}})}});\
table.set(tableIndex(1),host.callback);\
new DataView(memory.buffer).setInt32(1024,10,true);\
function load(base,tableBase) {{\
 const imports = {{env:{{memory,__indirect_function_table:table,callback:host.callback,\
   __memory_base:ptr(base),__table_base:ptr(tableBase),__table_base32:tableBase,__stack_pointer:new WebAssembly.Global({{value:type,mutable:true}},ptr(250000))}},\
   'GOT.mem':{{}},'GOT.func':{{}}}};\
 for(const i of WebAssembly.Module.imports(module)) {{\
  if(i.module==='env' && i.kind==='function' && !(i.name in imports.env)) imports.env[i.name]=()=>0;\
  if(i.module.startsWith('GOT.')) imports[i.module][i.name]=new WebAssembly.Global({{value:type,mutable:true}},ptr(0));\
 }}\
 const e = new WebAssembly.Instance(module,imports).exports;\
 const overrides = {overrides};\
 for(const [name,g] of Object.entries(imports['GOT.mem']))\
   g.value = ptr(overrides[name] ?? (name==='external'?1024:(e[name]?base+Number(e[name].value):0)));\
 let next=100;\
 for(const [name,g] of Object.entries(imports['GOT.func'])) {{\
  if(name==='callback') g.value=ptr(1);\
  else if(!e[name]) g.value=ptr(0);\
  else {{ table.set(tableIndex(next),e[name]); g.value=ptr(next++); }}\
 }}\
 e.__wasm_apply_data_relocs?.(); e.__wasm_call_ctors?.();\
 return e;\
}}\
const a=load(4096,16),b=load(8192,32);\
console.log(JSON.stringify({expression}));"
        );
        let out = run_ok(Command::new("node").arg("-e").arg(js).arg(&saved).arg(&host));
        serde_json::from_str(&out.stdout).unwrap()
    }
}
