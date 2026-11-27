//! A scratch harness of C and assembly objects compiled by clang, linked by
//! bald and the reference wasm-ld and run under Node, with the readers of
//! linked modules its tests share.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_wasm_objects::{LINKERS, Linker, node_runs_wasm64, parts};
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub(crate) const BALD: Linker = Linker::Bald;
pub(crate) const LLD: Linker = Linker::Lld;

/// `--unresolved-symbols=import-dynamic`: like wasm-ld, bald reports
/// undefined symbols in `--shared` and `--pie` links; tests that expect the
/// loader to supply them ask for it.
pub(crate) const IMPORT_DYNAMIC: &str = "--unresolved-symbols=import-dynamic";

/// A JS function expression that calls `f` and returns "trap" when it traps.
pub(crate) const TRAP_OR: &str =
    "(f=>{try{return f()}catch(x){return x instanceof WebAssembly.RuntimeError?\"trap\":String(x)}})";

/// A JS expression that calls `call` and reports whether it trapped.
pub(crate) fn trapped(call: &str) -> String {
    format!("(()=>{{try{{{call};return false}}catch(x){{return x instanceof WebAssembly.RuntimeError}}}})()")
}

/// Arguments of mixed path and string types.
pub(crate) fn argv(items: &[&dyn AsRef<OsStr>]) -> Vec<OsString> {
    items.iter().map(|item| item.as_ref().to_owned()).collect()
}

pub(crate) fn os(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

pub(crate) fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

pub(crate) fn read(path: impl AsRef<Path>) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// A finished command: its exit code (None when killed), stdout and stderr.
pub(crate) struct Out {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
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
pub(crate) fn tool<A: AsRef<OsStr>>(program: &str, args: &[A]) -> Out {
    run_ok(Command::new(program).args(args))
}

/// Runs `command` with `args` in `cwd` (or the current directory).
pub(crate) fn tool_in(mut command: Command, args: &[&str], cwd: Option<&Path>) -> Out {
    command.args(args);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    run_command(&mut command)
}

/// Node's flags for memory64 modules, and the memory descriptor and initial
/// size it accepts for an imported memory64.
fn memory64() -> &'static (Vec<&'static str>, String, String) {
    static MEMORY64: OnceLock<(Vec<&'static str>, String, String)> = OnceLock::new();
    MEMORY64.get_or_init(|| {
        let flags = if tool("node", &["--v8-options"]).stdout.contains("--experimental-wasm-memory64") {
            vec!["--experimental-wasm-memory64"]
        } else {
            Vec::new()
        };
        // Older V8 uses `index`, newer engines `address`, and unknown fields
        // are ignored: instantiate a tiny memory64 import to tell.
        let probe = "const module=new WebAssembly.Module(Uint8Array.from([\
            0,97,115,109,1,0,0,0,2,15,1,3,101,110,118,6,109,101,109,111,114,121,2,4,1]));\
            for(const property of ['address','index'])for(const initial of [4n,4]){try{\
            const memory=new WebAssembly.Memory({initial,[property]:'i64'});\
            new WebAssembly.Instance(module,{env:{memory}});\
            console.log(JSON.stringify([property,typeof initial==='bigint'?'4n':'4']));process.exit(0)}catch(_){}}\
            throw Error('Node cannot instantiate imported wasm64 memory')";
        let mut args: Vec<&str> = flags.clone();
        args.extend(["-e", probe]);
        let value: Value = serde_json::from_str(&tool("node", &args).stdout).unwrap();
        (flags, format!("{}:'i64'", value[0].as_str().unwrap()), value[1].as_str().unwrap().to_owned())
    })
}

pub(crate) fn memory64_node_flags() -> &'static [&'static str] {
    &memory64().0
}

pub(crate) fn memory64_descriptor() -> &'static str {
    &memory64().1
}

pub(crate) fn memory64_initial() -> &'static str {
    &memory64().2
}

/// Runs `js` under Node with `flags` and script arguments `args`.
pub(crate) fn node<A: AsRef<OsStr>>(flags: &[&str], js: &str, args: &[A]) -> String {
    run_ok(Command::new("node").args(flags).arg("-e").arg(js).args(args)).stdout
}

pub(crate) fn node_json<A: AsRef<OsStr>>(flags: &[&str], js: &str, args: &[A]) -> Value {
    serde_json::from_str(&node(flags, js, args)).unwrap()
}

/// The JSON `[module.]name` lists of a module's imports and exports.
pub(crate) const MODULE_IMPORTS: &str = "console.log(JSON.stringify(WebAssembly.Module.imports(\
    new WebAssembly.Module(require('fs').readFileSync(process.argv[1])))))";
pub(crate) const MODULE_EXPORTS: &str = "console.log(JSON.stringify(WebAssembly.Module.exports(\
    new WebAssembly.Module(require('fs').readFileSync(process.argv[1])))))";

/// The `name` fields of `MODULE_IMPORTS` or `MODULE_EXPORTS` for `path`.
pub(crate) fn entry_names(path: &Path, js: &str) -> Vec<String> {
    let value = node_json(&[], js, &[path]);
    value.as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap().to_owned()).collect()
}

pub(crate) fn json_strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
}

/// The module's function imports as `module.name`.
pub(crate) fn function_imports(path: &Path) -> Vec<String> {
    let js = "console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(\
              require('fs').readFileSync(process.argv[1]))).filter(i=>i.kind==='function').map(i=>i.module+'.'+i.name)))";
    serde_json::from_value(node_json(&[], js, &[path])).unwrap()
}

/// `module.name:kind` of each import, in order, and the sorted export names.
pub(crate) fn listing(path: &Path) -> (Vec<String>, Vec<String>) {
    let js = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
              console.log(JSON.stringify([WebAssembly.Module.imports(m).map(i=>i.module+'.'+i.name+':'+i.kind),\
              WebAssembly.Module.exports(m).map(e=>e.name).sort()]))";
    serde_json::from_value(node_json(&[], js, &[path])).unwrap()
}

/// `name:kind` of each export, sorted.
pub(crate) fn export_kinds(path: &Path) -> Vec<String> {
    let js = "console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(\
              require('fs').readFileSync(process.argv[1]))).map(e=>e.name+':'+e.kind).sort()))";
    serde_json::from_value(node_json(&[], js, &[path])).unwrap()
}

/// The JSON value of `expression` after validating and instantiating
/// `path`; it sees the module as `m` and exports as `e`.
pub(crate) fn execute(path: &Path, expression: &str) -> Value {
    execute_flags(&[], path, expression, "{}")
}

/// `execute` with the JS `imports`.
pub(crate) fn execute_with(path: &Path, expression: &str, imports: &str) -> Value {
    execute_flags(&[], path, expression, imports)
}

/// `execute_with` under Node `flags`.
pub(crate) fn execute_flags(flags: &[&str], path: &Path, expression: &str, imports: &str) -> Value {
    let js = format!(
        "const bytes=require('fs').readFileSync(process.argv[1]);\
         if(!WebAssembly.validate(bytes))throw Error('invalid module');\
         const m=new WebAssembly.Module(bytes);\
         const e=new WebAssembly.Instance(m,{imports}).exports;\
         console.log(JSON.stringify({expression}));"
    );
    node_json(flags, &js, &[path])
}

/// A scratch directory of C and assembly objects and outputs.
pub(crate) struct W {
    dir: tempfile::TempDir,
    partials: Cell<usize>,
}

impl W {
    /// The harness, when clang, llvm-ar, Node and the reference wasm-ld
    /// exist.
    pub(crate) fn new() -> Option<W> {
        Self::with(&[])
    }

    /// `new`, when `tools` also exist.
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
        Some(W { dir: tempfile::tempdir().unwrap(), partials: Cell::new(0) })
    }

    /// `with`, when Node also runs memory64 modules.
    pub(crate) fn wide(tools: &[&str]) -> Option<W> {
        let scratch = W::with(tools)?;
        node_runs_wasm64().then_some(scratch)
    }

    pub(crate) fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Compiles `source`, written to `file`, with `compiler` and `args`
    /// into an object named after the file.
    pub(crate) fn compile_with(&self, compiler: &str, file: &str, source: &str, args: &[&str]) -> PathBuf {
        let path = self.path(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        run_ok(Command::new(compiler).args(args).arg("-c").arg(&path).arg("-o").arg(&object));
        object
    }

    /// `compile_with` clang.
    pub(crate) fn compile(&self, file: &str, source: &str, args: &[&str]) -> PathBuf {
        self.compile_with("clang", file, source, args)
    }

    /// Compiles C `source` at -O1 for wasm32 with function and data
    /// sections into `name.o`; later `flags` win.
    pub(crate) fn obj(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        self.obj_with("clang", name, source, flags)
    }

    pub(crate) fn obj_with(&self, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let base = ["--target=wasm32-unknown-unknown", "-O1", "-ffunction-sections", "-fdata-sections"];
        self.compile_with(compiler, &format!("{name}.c"), source, &[&base[..], flags].concat())
    }

    /// Assembles `source` for wasm32 with `flags` into `name.o`.
    pub(crate) fn assembled(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        self.compile(&format!("{name}.s"), source, &[&["--target=wasm32"][..], flags].concat())
    }

    /// Runs llvm-ar with `args` in the scratch directory.
    pub(crate) fn llvm_ar(&self, args: &[&str]) {
        let out = tool_in(Command::new("llvm-ar"), args, Some(self.dir()));
        assert!(out.ok(), "llvm-ar {args:?}: {}", out.stderr);
    }

    /// Archives `members` into `name` with llvm-ar `operation`, replacing
    /// any earlier archive.
    pub(crate) fn ar<A: AsRef<OsStr>>(&self, operation: &str, name: &str, members: &[A]) -> PathBuf {
        let archive = self.path(name);
        let _ = std::fs::remove_file(&archive);
        tool("llvm-ar", &[&[OsStr::new(operation), archive.as_os_str()][..], &os_args(members)].concat());
        archive
    }

    /// Archives `members` into a fresh `name` with `llvm-ar rcs`.
    pub(crate) fn archive<A: AsRef<OsStr>>(&self, name: &str, members: &[A]) -> PathBuf {
        self.ar("rcs", name, members)
    }

    /// Runs `linker` with `args` in the scratch directory.
    pub(crate) fn run<A: AsRef<OsStr>>(&self, linker: Linker, args: &[A]) -> Out {
        run_command(linker.command().current_dir(self.dir()).args(args))
    }

    /// Runs `linker` with `args`, which must succeed.
    pub(crate) fn run_ok<A: AsRef<OsStr>>(&self, linker: Linker, args: &[A]) -> Out {
        let out = self.run(linker, args);
        assert!(out.ok(), "{linker:?} {:?}: {}", os_args(args), out.stderr);
        out
    }

    /// Runs `linker` with `args`, which must fail.
    pub(crate) fn fail<A: AsRef<OsStr>>(&self, linker: Linker, args: &[A]) -> Out {
        let out = self.run(linker, args);
        assert!(!out.ok(), "{linker:?} {:?} succeeded", os_args(args));
        out
    }

    /// Runs `linker --no-entry flags inputs -o output`.
    pub(crate) fn try_link<A: AsRef<OsStr>>(&self, linker: Linker, inputs: &[A], flags: &[&str], output: &Path) -> Out {
        let args = [
            &[OsStr::new("--no-entry")][..],
            &os_args(flags),
            &os_args(inputs),
            &[OsStr::new("-o"), output.as_os_str()],
        ];
        self.run(linker, &args.concat())
    }

    /// Links `--no-entry`, `flags`, then `inputs` into bald.wasm or lld.wasm.
    pub(crate) fn link<A: AsRef<OsStr>>(&self, inputs: &[A], flags: &[&str], linker: Linker) -> PathBuf {
        let out = self.path(if linker == BALD { "bald.wasm" } else { "lld.wasm" });
        let result = self.try_link(linker, inputs, flags, &out);
        assert!(result.ok(), "{linker:?} {flags:?} {:?}: {}", os_args(inputs), result.stderr);
        out
    }

    /// Links `-r`, `flags`, then `inputs` into a new partial object.
    pub(crate) fn partial<A: AsRef<OsStr>>(&self, inputs: &[A], flags: &[&str], linker: Linker) -> PathBuf {
        let index = self.partials.replace(self.partials.get() + 1);
        let out = self.path(&format!("partial{index}.o"));
        let args = [&[OsStr::new("-r")][..], &os_args(flags), &os_args(inputs), &[OsStr::new("-o"), out.as_os_str()]];
        self.run_ok(linker, &args.concat());
        out
    }

    /// Links `inputs` with `flags` by each linker; each output's
    /// `expression` must be `expected`.
    pub(crate) fn compare<A: AsRef<OsStr>>(&self, inputs: &[A], flags: &[&str], expression: &str, expected: Value) {
        self.compare_with(inputs, flags, expression, expected, "{}");
    }

    /// `compare` with the JS `imports`.
    pub(crate) fn compare_with<A: AsRef<OsStr>>(
        &self,
        inputs: &[A],
        flags: &[&str],
        expression: &str,
        expected: Value,
        imports: &str,
    ) {
        self.compare_on(&LINKERS, inputs, flags, expression, expected, imports);
    }

    /// `compare_with` by `linkers`.
    pub(crate) fn compare_on<A: AsRef<OsStr>>(
        &self,
        linkers: &[Linker],
        inputs: &[A],
        flags: &[&str],
        expression: &str,
        expected: Value,
        imports: &str,
    ) {
        for &linker in linkers {
            let out = self.link(inputs, flags, linker);
            assert_eq!(execute_with(&out, expression, imports), expected, "{linker:?} {flags:?}");
        }
    }

    /// Loads the side module `path` twice, at memory bases 4096 and 8192
    /// and table bases 16 and 32, as `a` and `b`, and returns the JSON
    /// value of `expression`. The host serves `callback` (doubling) at table
    /// slot 1 and the word 10 at address 1024 (`external`); `overrides`
    /// gives GOT.mem values by name. Other GOT.func imports take new slots
    /// from 100, and missing ones 0; other function imports return 0. The
    /// memory starts filled with `initial_fill`.
    pub(crate) fn shared_execute(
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
        let host = self.path("host-callback.wasm");
        self.run_ok(LLD, &argv(&[&"--no-entry", &"--export=callback", &helper, &"-o", &host]));
        let table64 = indirect_table_is_64(&saved);
        let js = SHARED_LOADER
            .replace("EXPRESSION", expression)
            .replace("OVERRIDES", overrides)
            .replace("MEMORY64_INITIAL", memory64_initial())
            .replace("MEMORY64_DESCRIPTOR", memory64_descriptor())
            .replace("MEMORY64", if memory64 { "true" } else { "false" })
            .replace("TABLE64_INITIAL", if memory64_initial().ends_with('n') { "128n" } else { "128" })
            .replace("TABLE64", if table64 { "true" } else { "false" })
            .replace("INITIAL_FILL", &initial_fill.to_string());
        let flags = if memory64 { memory64_node_flags() } else { &[] };
        node_json(flags, &js, &[saved, host])
    }

    /// `shared_execute` of a wasm32 module, with no overrides, in zeroed
    /// memory.
    pub(crate) fn shared(&self, path: &Path, expression: &str) -> Value {
        self.shared_execute(path, expression, "{}", false, 0)
    }
}

fn os_args<A: AsRef<OsStr>>(items: &[A]) -> Vec<&OsStr> {
    items.iter().map(AsRef::as_ref).collect()
}

const SHARED_LOADER: &str = r"const fs = require('fs');
const host = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const wide=MEMORY64, ptr=n=>wide?BigInt(n):n, type=wide?'i64':'i32';
const memory = new WebAssembly.Memory({initial:wide?MEMORY64_INITIAL:4,...(wide?{MEMORY64_DESCRIPTOR}:{})});
new Uint8Array(memory.buffer).fill(INITIAL_FILL);
const tableWide=TABLE64, tableIndex=n=>tableWide?BigInt(n):n;
const table = new WebAssembly.Table({initial:tableWide?TABLE64_INITIAL:128, element:'anyfunc',...(tableWide?{MEMORY64_DESCRIPTOR}:{})});
table.set(tableIndex(1),host.callback);
new DataView(memory.buffer).setInt32(1024,10,true);
function load(base,tableBase) {
 const imports = {env:{memory,__indirect_function_table:table,callback:host.callback,
   __memory_base:ptr(base),__table_base:ptr(tableBase),__table_base32:tableBase,__stack_pointer:new WebAssembly.Global({value:type,mutable:true},ptr(250000))},
   'GOT.mem':{},'GOT.func':{}};
 for(const i of WebAssembly.Module.imports(module)) {
  if(i.module==='env' && i.kind==='function' && !(i.name in imports.env)) imports.env[i.name]=()=>0;
  if(i.module.startsWith('GOT.')) imports[i.module][i.name]=new WebAssembly.Global({value:type,mutable:true},ptr(0));
 }
 const e = new WebAssembly.Instance(module,imports).exports;
 const overrides = OVERRIDES;
 for(const [name,g] of Object.entries(imports['GOT.mem']))
   g.value = ptr(overrides[name] ?? (name==='external'?1024:(e[name]?base+Number(e[name].value):0)));
 let next=100;
 for(const [name,g] of Object.entries(imports['GOT.func'])) {
  if(name==='callback') g.value=ptr(1);
  else if(!e[name]) g.value=ptr(0);
  else { table.set(tableIndex(next),e[name]); g.value=ptr(next++); }
 }
 e.__wasm_apply_data_relocs?.(); e.__wasm_call_ctors?.();
 return e;
}
const a=load(4096,16),b=load(8192,32);
console.log(JSON.stringify(EXPRESSION));";

/// The LEB128 value at `pos`, and the position after it.
pub(crate) fn leb(data: &[u8], pos: usize) -> (u64, usize) {
    let mut at = pos;
    (bald_test_support_wasm_reader::leb(data, &mut at), at)
}

/// `leb` as a length or index.
pub(crate) fn uleb(data: &[u8], pos: usize) -> (usize, usize) {
    let (value, pos) = leb(data, pos);
    (value as usize, pos)
}

/// The signed LEB128 value at `pos`, and the position after it.
pub(crate) fn sleb(data: &[u8], mut pos: usize) -> (i64, usize) {
    let (mut value, mut shift) = (0i64, 0);
    loop {
        let byte = data[pos];
        pos += 1;
        value |= i64::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            if byte & 64 != 0 && shift < 64 {
                value -= 1 << shift;
            }
            return (value, pos);
        }
    }
}

/// `(id, payload)` for each section of a binary module.
pub(crate) fn wasm_sections(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut pos = 8;
    let mut result = Vec::new();
    while pos < data.len() {
        let kind = data[pos];
        let (size, start) = uleb(data, pos + 1);
        result.push((kind, &data[start..start + size]));
        pos = start + size;
    }
    result
}

/// The payload after the name of custom section `label`.
pub(crate) fn custom_payload(data: &[u8], label: &str) -> Option<Vec<u8>> {
    bald_test_support_wasm_reader::sections(data)
        .into_iter()
        .find(|(id, name, _)| *id == 0 && name == label)
        .map(|(_, _, payload)| payload.to_vec())
}

/// The custom sections of `path` by name.
pub(crate) fn custom_sections(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let data = read(path);
    bald_test_support_wasm_reader::sections(&data)
        .into_iter()
        .filter(|(id, _, _)| *id == 0)
        .map(|(_, name, payload)| (name, payload.to_vec()))
        .collect()
}

/// The payload of the first section `id` of `path`, which must exist.
pub(crate) fn payload(path: &Path, id: u8) -> Vec<u8> {
    parts(path).into_iter().find(|(kind, _)| *kind == id).unwrap().1
}

/// The kind of the import at `pos`, and the position after it.
pub(crate) fn skip_import(payload: &[u8], mut pos: usize) -> (u8, usize) {
    for _ in 0..2 {
        let (length, next) = uleb(payload, pos);
        pos = next + length;
    }
    let kind = payload[pos];
    pos += 1;
    match kind {
        0 => pos = leb(payload, pos).1,
        1 | 2 => {
            pos += usize::from(kind == 1);
            let (flags, next) = leb(payload, pos);
            pos = next;
            for _ in 0..if flags & 1 != 0 { 2 } else { 1 } {
                pos = leb(payload, pos).1;
            }
            if kind == 2 && flags & 8 != 0 {
                pos = leb(payload, pos).1;
            }
        }
        3 => pos += 2,
        4 => pos = leb(payload, pos + 1).1,
        _ => panic!("import kind {kind}"),
    }
    (kind, pos)
}

/// `(flags, minimum, maximum, page exponent)` of the module's (imported)
/// memory.
pub(crate) fn memory_limits(path: &Path, imported: bool) -> (u64, u64, Option<u64>, u64) {
    let data = read(path);
    for (kind, payload) in wasm_sections(&data) {
        if kind != if imported { 2 } else { 5 } {
            continue;
        }
        let (count, mut pos) = leb(payload, 0);
        if imported {
            let mut found = false;
            for _ in 0..count {
                let mut at = pos;
                for _ in 0..2 {
                    let (length, next) = uleb(payload, at);
                    at = next + length;
                }
                if payload[at] == 2 {
                    pos = at + 1;
                    found = true;
                    break;
                }
                pos = skip_import(payload, pos).1;
            }
            if !found {
                break;
            }
        }
        let (flags, next) = leb(payload, pos);
        let (minimum, next) = leb(payload, next);
        let (maximum, next) = if flags & 1 != 0 {
            let (maximum, next) = leb(payload, next);
            (Some(maximum), next)
        } else {
            (None, next)
        };
        let exponent = if flags & 8 != 0 { leb(payload, next).0 } else { 16 };
        return (flags, minimum, maximum, exponent);
    }
    panic!("missing memory");
}

/// Whether the imported `__indirect_function_table` is a table64.
pub(crate) fn indirect_table_is_64(path: &Path) -> bool {
    let data = read(path);
    for (kind, payload) in wasm_sections(&data) {
        if kind != 2 {
            continue;
        }
        let (count, mut pos) = leb(payload, 0);
        for _ in 0..count {
            let mut entry = pos;
            let mut field = &payload[..0];
            for _ in 0..2 {
                let (length, next) = uleb(payload, entry);
                field = &payload[next..next + length];
                entry = next + length;
            }
            if payload[entry] == 1 && field == b"__indirect_function_table" {
                assert_eq!(payload[entry + 1], 0x70);
                return leb(payload, entry + 2).0 & 4 != 0;
            }
            pos = skip_import(payload, pos).1;
        }
    }
    false
}

/// A constant expression's value, reading `global.get` as 0 (a zero
/// `__memory_base`), and the position after it.
pub(crate) fn constant(payload: &[u8], mut pos: usize) -> (i64, usize) {
    let mut value = 0;
    while payload[pos] != 0x0b {
        match payload[pos] {
            0x41 | 0x42 => (value, pos) = sleb(payload, pos + 1),
            0x23 => pos = leb(payload, pos + 1).1,
            0x6a | 0x7c => pos += 1,
            opcode => panic!("constant opcode {opcode:#x}"),
        }
    }
    (value, pos + 1)
}

/// The module's constant global exports by name, and the start and image
/// of its active data segments without leading or trailing zeros.
pub(crate) type Layout = (BTreeMap<String, i64>, usize, Vec<u8>);

pub(crate) fn data_layout(path: &Path) -> Layout {
    let data = read(path);
    let (mut imported, mut globals, mut exports, mut image) = (0, Vec::new(), BTreeMap::new(), Vec::new());
    for (kind, payload) in wasm_sections(&data) {
        if ![2, 6, 7, 11].contains(&kind) {
            continue;
        }
        let (count, mut pos) = leb(payload, 0);
        for _ in 0..count {
            match kind {
                2 => {
                    let (import, next) = skip_import(payload, pos);
                    imported += usize::from(import == 3);
                    pos = next;
                }
                6 => {
                    let (value, next) = constant(payload, pos + 2);
                    globals.push(value);
                    pos = next;
                }
                7 => {
                    let (length, next) = uleb(payload, pos);
                    let name = String::from_utf8(payload[next..next + length].to_vec()).unwrap();
                    let export = payload[next + length];
                    let (index, next) = uleb(payload, next + length + 1);
                    if export == 3 && index >= imported {
                        exports.insert(name, globals[index - imported]);
                    }
                    pos = next;
                }
                _ => {
                    let (flags, mut next) = leb(payload, pos);
                    let mut address = None;
                    if flags != 1 {
                        if flags == 2 {
                            next = leb(payload, next).1;
                        }
                        let (value, after) = constant(payload, next);
                        address = Some(value as usize);
                        next = after;
                    }
                    let (length, next) = uleb(payload, next);
                    if let Some(address) = address {
                        if image.len() < address + length {
                            image.resize(address + length, 0);
                        }
                        image[address..address + length].copy_from_slice(&payload[next..next + length]);
                    }
                    pos = next + length;
                }
            }
        }
    }
    let end = image.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let start = image[..end].iter().position(|&b| b != 0).unwrap_or(end);
    (exports, start, image[start..end].to_vec())
}

/// The function subsection of the module's name section.
pub(crate) fn function_names(path: &Path) -> BTreeMap<u64, String> {
    bald_test_support_wasm_reader::function_names(&read(path)).into_iter().collect()
}

/// The sorted names in `path`'s `name` function subsection.
pub(crate) fn sorted_function_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = function_names(path).into_values().collect();
    names.sort();
    names
}

/// The subsections of `dylink.0` as `(kind, payload)`.
pub(crate) fn dylink_subsections(path: &Path) -> Vec<(u8, Vec<u8>)> {
    let data = read(path);
    assert_eq!(data[8], 0, "dylink.0 comes first");
    let payload = custom_payload(&data, "dylink.0").expect("dylink.0");
    let mut pos = 0;
    let mut result = Vec::new();
    while pos < payload.len() {
        let kind = payload[pos];
        let (size, start) = uleb(&payload, pos + 1);
        result.push((kind, payload[start..start + size].to_vec()));
        pos = start + size;
    }
    result
}

fn string(data: &[u8], pos: usize) -> (String, usize) {
    let mut at = pos;
    let name = bald_test_support_wasm_reader::name(data, &mut at);
    (name, at)
}

/// The strings of `dylink.0` subsection `kind` (2: needed libraries, 5:
/// runtime paths).
pub(crate) fn dependency_names(path: &Path, kind: u8) -> Vec<String> {
    let Some((_, payload)) = dylink_subsections(path).into_iter().find(|(k, _)| *k == kind) else {
        return Vec::new();
    };
    let (count, mut pos) = leb(&payload, 0);
    (0..count)
        .map(|_| {
            let (name, next) = string(&payload, pos);
            pos = next;
            name
        })
        .collect()
}

/// `dylink.0`'s import-info flags by `(module, field)`.
pub(crate) fn dylink_import_flags(path: &Path) -> BTreeMap<(String, String), u64> {
    let mut flags = BTreeMap::new();
    for (_, payload) in dylink_subsections(path).into_iter().filter(|(k, _)| *k == 4) {
        let (count, mut pos) = leb(&payload, 0);
        for _ in 0..count {
            let (module, next) = string(&payload, pos);
            let (field, next) = string(&payload, next);
            let (value, next) = leb(&payload, next);
            flags.insert((module, field), value);
            pos = next;
        }
    }
    flags
}

/// `dylink.0`'s memory info: memory size, alignment, table size and table
/// alignment.
pub(crate) fn dylink_memory_info(path: &Path) -> [u64; 4] {
    let (kind, payload) = dylink_subsections(path).into_iter().next().unwrap();
    assert_eq!(kind, 1);
    let mut pos = 0;
    let info = [0; 4].map(|_| {
        let (value, next) = leb(&payload, pos);
        pos = next;
        value
    });
    assert_eq!(pos, payload.len());
    info
}

/// The major version of `tool --version` (LLD or clang).
fn llvm_major(tool: &str) -> u32 {
    let text = run_ok(Command::new(tool).arg("--version")).stdout;
    let at = text.find("LLD ").map(|i| i + 4).or_else(|| text.find("clang version ").map(|i| i + 14)).unwrap();
    text[at..].split('.').next().unwrap().parse().unwrap()
}

/// The major version of the clang on PATH.
pub(crate) fn clang_major() -> u32 {
    static MAJOR: OnceLock<u32> = OnceLock::new();
    *MAJOR.get_or_init(|| llvm_major("clang"))
}

/// The major version of the reference wasm-ld.
pub(crate) fn lld_major() -> u32 {
    static MAJOR: OnceLock<u32> = OnceLock::new();
    *MAJOR.get_or_init(|| llvm_major(reference_lld_path(Flavor::WasmLd).to_str().unwrap()))
}

/// A clang of at least `major`: the one on PATH, else the newest `clang-N`.
pub(crate) fn clang_at_least(major: u32) -> Option<String> {
    if clang_major() >= major {
        return Some("clang".into());
    }
    let found = (major..=30).rev().map(|n| format!("clang-{n}")).find(|name| available(name));
    if found.is_none() {
        eprintln!("skipping: needs clang {major} or newer");
    }
    found
}

/// The linkers whose wasm32 or wasm64 output a test can compare. LLVM 19
/// made wasm64 indirect function tables 64-bit in clang and wasm-ld
/// together; an older clang still wraps call_indirect indices to i32, so
/// the reference wasm-ld turns its objects into invalid wasm64 modules.
pub(crate) fn differential_linkers(wide: bool) -> Vec<Linker> {
    if wide && clang_major() < 19 { vec![BALD] } else { LINKERS.to_vec() }
}

/// The memory widths to run: wasm32, then memory64 where Node runs it.
pub(crate) fn widths() -> Vec<bool> {
    if node_runs_wasm64() { vec![false, true] } else { vec![false] }
}

/// The `-mwasm64` link flag for `wide`.
pub(crate) fn wide_flag(wide: bool) -> &'static [&'static str] {
    if wide { &["-mwasm64"] } else { &[] }
}

/// The `--target=wasm64` compile flag for `wide`.
pub(crate) fn wide_target(wide: bool) -> &'static [&'static str] {
    if wide { &["--target=wasm64"] } else { &[] }
}

/// `wide_flag` and `wide_target`.
pub(crate) fn width(wide: bool) -> (&'static [&'static str], &'static [&'static str]) {
    (wide_flag(wide), wide_target(wide))
}

/// The values after `key:` on the lines of `text` that hold one.
pub(crate) fn yaml_values<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let key = format!("{key}:");
    text.lines()
        .filter_map(|line| line.trim_start().strip_prefix(key.as_str()))
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(str::trim)
        .collect()
}

/// The leading run of word characters of `text`.
pub(crate) fn word(text: &str) -> &str {
    &text[..text.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(text.len())]
}

/// `data` with every `from` replaced by `to`.
pub(crate) fn replace_bytes(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        if data[at..].starts_with(from) {
            out.extend_from_slice(to);
            at += from.len();
        } else {
            out.push(data[at]);
            at += 1;
        }
    }
    out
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

/// Diagnostics with the linker-name and severity prefixes removed.
pub(crate) fn diagnostics(output: &Out) -> Vec<String> {
    output
        .stderr
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut rest = line;
            for prefix in ["wasm-ld: ", "bald-wasm: ", "bald: "] {
                if let Some(stripped) = rest.strip_prefix(prefix) {
                    rest = stripped;
                    if (rest.starts_with("error") || rest.starts_with("warning"))
                        && let Some((severity, message)) = rest.split_once(": ")
                        && !severity.contains(':')
                    {
                        rest = message;
                    }
                    break;
                }
            }
            rest.to_owned()
        })
        .collect()
}

/// The native LTO adapter beside bald, when it is built.
pub(crate) fn lto_adapter() -> Option<PathBuf> {
    let path = bald_test_support_base::bald_executable().with_file_name(bald_test_support_lto::HELPER_FILE_NAME);
    path.is_file().then_some(path)
}

/// Whether bald finds the LLVM resolution worker (the native LTO helper),
/// building it beside bald when an LLVM toolchain allows.
pub(crate) fn lto_helper() -> bool {
    bald_test_support_lto::helper::native_helper(&bald_test_support_base::bald_executable()).is_some()
}
