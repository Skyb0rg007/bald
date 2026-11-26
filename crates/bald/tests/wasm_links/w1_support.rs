//! A harness over C objects linked by bald and the reference wasm-ld and
//! run under Node: side-module loading and readers of linked modules.

use bald_test_support_base::elf_tools::available;
use bald_test_support_wasm_objects::{Linker, Scratch};
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Arguments of mixed path and string types.
pub(crate) fn argv(items: &[&dyn AsRef<OsStr>]) -> Vec<OsString> {
    items.iter().map(|item| item.as_ref().to_owned()).collect()
}

/// `--unresolved-symbols=import-dynamic`: like wasm-ld, bald reports
/// undefined symbols in `--shared` and `--pie` links; tests that expect the
/// loader to supply them ask for it.
pub(crate) const IMPORT_DYNAMIC: &str = "--unresolved-symbols=import-dynamic";

/// A finished command's status and text.
pub(crate) struct Run {
    pub(crate) ok: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

pub(crate) fn command(mut command: Command) -> Run {
    let output = command.env("LLVM_DISABLE_SYMBOLIZATION", "1").output().unwrap();
    Run {
        ok: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Runs `program` with `args`, which must succeed, and returns its stdout.
pub(crate) fn tool<A: AsRef<OsStr>>(program: &str, args: &[A]) -> String {
    let mut c = Command::new(program);
    c.args(args);
    let result = command(c);
    assert!(result.ok, "{program}: {}", result.stderr);
    result.stdout
}

/// Node's flags for memory64 modules, and the memory descriptor and initial
/// size it accepts for an imported memory64.
fn memory64() -> &'static (Vec<&'static str>, String, String) {
    static MEMORY64: OnceLock<(Vec<&'static str>, String, String)> = OnceLock::new();
    MEMORY64.get_or_init(|| {
        let flags = if tool("node", &["--v8-options"]).contains("--experimental-wasm-memory64") {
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
        let value: Value = serde_json::from_str(&tool("node", &args)).unwrap();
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
    let mut c = Command::new("node");
    c.args(flags).arg("-e").arg(js).args(args);
    let result = command(c);
    assert!(result.ok, "node: {}", result.stderr);
    result.stdout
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

/// A scratch directory of C objects and outputs.
pub(crate) struct W {
    scratch: Scratch,
    partials: Cell<usize>,
}

impl W {
    /// The harness, when clang, llvm-ar, the LLVM tools and the reference
    /// wasm-ld exist.
    pub(crate) fn new() -> Option<W> {
        Self::with(&[])
    }

    pub(crate) fn with(tools: &[&str]) -> Option<W> {
        let scratch = Scratch::new(&["clang", "llvm-ar"], true)?;
        for tool in tools {
            if !available(tool) {
                eprintln!("skipping: {tool} not available");
                return None;
            }
        }
        Some(W { scratch, partials: Cell::new(0) })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.scratch.path(name)
    }

    /// Compiles C `source` at -O1 with function and data sections into
    /// `name.o`.
    pub(crate) fn obj(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let c = self.path(&format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let o = c.with_extension("o");
        let mut args =
            argv(&[&"--target=wasm32-unknown-unknown", &"-O1", &"-ffunction-sections", &"-fdata-sections", &"-c"]);
        args.extend(argv(&[&c, &"-o", &o]));
        args.extend(flags.iter().map(OsString::from));
        tool("clang", &args);
        o
    }

    /// Assembles `source` for wasm32 with `flags` into `name.o`.
    pub(crate) fn assembled(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let s = self.path(&format!("{name}.s"));
        std::fs::write(&s, source).unwrap();
        let o = s.with_extension("o");
        let mut args = argv(&[&"--target=wasm32"]);
        args.extend(flags.iter().map(OsString::from));
        args.extend(argv(&[&"-c", &s, &"-o", &o]));
        tool("clang", &args);
        o
    }

    /// Archives `members` into `name` with llvm-ar `operation`, replacing
    /// any earlier archive.
    pub(crate) fn ar(&self, operation: &str, name: &str, members: &[PathBuf]) -> PathBuf {
        let archive = self.path(name);
        let _ = std::fs::remove_file(&archive);
        let mut args = argv(&[&operation, &archive]);
        args.extend(members.iter().map(OsString::from));
        tool("llvm-ar", &args);
        archive
    }

    /// Runs `linker` with `args` in the scratch directory.
    pub(crate) fn run<A: AsRef<OsStr>>(&self, linker: Linker, args: &[A]) -> Run {
        let mut c = linker.command();
        c.current_dir(self.path("")).args(args);
        command(c)
    }

    /// Runs `linker` with `args`, which must succeed.
    pub(crate) fn run_ok<A: AsRef<OsStr>>(&self, linker: Linker, args: &[A]) -> Run {
        let result = self.run(linker, args);
        assert!(result.ok, "{linker:?} {:?}: {}", args.iter().map(AsRef::as_ref).collect::<Vec<_>>(), result.stderr);
        result
    }

    /// Links `--no-entry`, `flags`, then `inputs` into bald.wasm or lld.wasm.
    pub(crate) fn link<A: AsRef<OsStr>>(&self, inputs: &[A], flags: &[&str], linker: Linker) -> PathBuf {
        let out = self.path(if linker == Linker::Bald { "bald.wasm" } else { "lld.wasm" });
        let mut args = argv(&[&"--no-entry"]);
        args.extend(flags.iter().map(OsString::from));
        args.extend(inputs.iter().map(|i| i.as_ref().to_owned()));
        args.extend(argv(&[&"-o", &out]));
        self.run_ok(linker, &args);
        out
    }

    /// Links `-r` into a new partial object.
    pub(crate) fn partial<A: AsRef<OsStr>>(&self, inputs: &[A], flags: &[&str], linker: Linker) -> PathBuf {
        let index = self.partials.replace(self.partials.get() + 1);
        let out = self.path(&format!("partial{index}.o"));
        let mut args = argv(&[&"-r"]);
        args.extend(flags.iter().map(OsString::from));
        args.extend(inputs.iter().map(|i| i.as_ref().to_owned()));
        args.extend(argv(&[&"-o", &out]));
        self.run_ok(linker, &args);
        out
    }

    /// The JSON value of `expression` after validating and instantiating
    /// `path` with `imports`; it sees the module as `m` and exports as `e`.
    pub(crate) fn execute(&self, path: &Path, expression: &str, imports: &str) -> Value {
        self.execute_with(&[], path, expression, imports)
    }

    pub(crate) fn execute_with(&self, flags: &[&str], path: &Path, expression: &str, imports: &str) -> Value {
        let js = format!(
            "const bytes=require('fs').readFileSync(process.argv[1]);\
             if(!WebAssembly.validate(bytes))throw Error('invalid module');\
             const m=new WebAssembly.Module(bytes);\
             const e=new WebAssembly.Instance(m,{imports}).exports;\
             console.log(JSON.stringify({expression}));"
        );
        node_json(flags, &js, &[path])
    }

    /// Links `inputs` with `flags` by each linker; each output's
    /// `expression` must be `expected`.
    pub(crate) fn compare<A: AsRef<OsStr>>(
        &self,
        inputs: &[A],
        flags: &[&str],
        expression: &str,
        expected: Value,
        imports: &str,
    ) {
        for linker in [Linker::Bald, Linker::Lld] {
            let out = self.link(inputs, flags, linker);
            assert_eq!(self.execute(&out, expression, imports), expected, "{linker:?} {flags:?}");
        }
    }

    /// Loads the side module `path` twice, at memory bases 4096 and 8192
    /// and table bases 16 and 32, as `a` and `b`, and returns the JSON
    /// value of `expression`. The host serves `callback` (doubling) at table
    /// slot 1 and the word 10 at address 1024 (`external`); `overrides`
    /// gives GOT.mem values by name. Other GOT.func imports take new slots
    /// from 100, and missing ones 0.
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
        self.run_ok(Linker::Lld, &argv(&[&"--no-entry", &"--export=callback", &helper, &"-o", &host]));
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

    pub(crate) fn shared(&self, path: &Path, expression: &str) -> Value {
        self.shared_execute(path, expression, "{}", false, 0)
    }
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
pub(crate) fn leb(data: &[u8], mut pos: usize) -> (u64, usize) {
    let (mut value, mut shift) = (0u64, 0);
    loop {
        let byte = data[pos];
        pos += 1;
        value |= u64::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            return (value, pos);
        }
    }
}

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

fn len(data: &[u8], pos: usize) -> (usize, usize) {
    let (value, pos) = leb(data, pos);
    (value as usize, pos)
}

/// `(id, payload)` for each section of a binary module.
pub(crate) fn wasm_sections(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut pos = 8;
    let mut result = Vec::new();
    while pos < data.len() {
        let kind = data[pos];
        let (size, start) = len(data, pos + 1);
        result.push((kind, &data[start..start + size]));
        pos = start + size;
    }
    result
}

/// The payload after the name of custom section `label`.
pub(crate) fn custom_payload(data: &[u8], label: &str) -> Option<Vec<u8>> {
    wasm_sections(data).into_iter().find_map(|(kind, payload)| {
        if kind != 0 {
            return None;
        }
        let (size, pos) = len(payload, 0);
        (&payload[pos..pos + size] == label.as_bytes()).then(|| payload[pos + size..].to_vec())
    })
}

/// The kind of the import at `pos`, and the position after it.
pub(crate) fn skip_import(payload: &[u8], mut pos: usize) -> (u8, usize) {
    for _ in 0..2 {
        let (length, next) = len(payload, pos);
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

/// `(flags, minimum, maximum, page exponent)` of the module's memory.
pub(crate) fn memory_limits(path: &Path, imported: bool) -> (u64, u64, Option<u64>, u64) {
    let data = std::fs::read(path).unwrap();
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
                    let (length, next) = len(payload, at);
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
    let data = std::fs::read(path).unwrap();
    for (kind, payload) in wasm_sections(&data) {
        if kind != 2 {
            continue;
        }
        let (count, mut pos) = leb(payload, 0);
        for _ in 0..count {
            let mut entry = pos;
            let mut field = &payload[..0];
            for _ in 0..2 {
                let (length, next) = len(payload, entry);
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
    let data = std::fs::read(path).unwrap();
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
                    let (length, next) = len(payload, pos);
                    let name = String::from_utf8(payload[next..next + length].to_vec()).unwrap();
                    let export = payload[next + length];
                    let (index, next) = len(payload, next + length + 1);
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
                    let (length, next) = len(payload, next);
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
    let data = std::fs::read(path).unwrap();
    let Some(payload) = custom_payload(&data, "name") else {
        return BTreeMap::new();
    };
    let mut pos = 0;
    while pos < payload.len() {
        let subsection = payload[pos];
        let (size, start) = len(&payload, pos + 1);
        if subsection == 1 {
            let mut names = BTreeMap::new();
            let (count, mut at) = leb(&payload, start);
            for _ in 0..count {
                let (index, next) = leb(&payload, at);
                let (length, next) = len(&payload, next);
                names.insert(index, String::from_utf8(payload[next..next + length].to_vec()).unwrap());
                at = next + length;
            }
            return names;
        }
        pos = start + size;
    }
    BTreeMap::new()
}

/// The subsections of `dylink.0` as `(kind, payload)`.
pub(crate) fn dylink_subsections(path: &Path) -> Vec<(u8, Vec<u8>)> {
    let data = std::fs::read(path).unwrap();
    assert_eq!(data[8], 0, "dylink.0 comes first");
    let payload = custom_payload(&data, "dylink.0").expect("dylink.0");
    let mut pos = 0;
    let mut result = Vec::new();
    while pos < payload.len() {
        let kind = payload[pos];
        let (size, start) = len(&payload, pos + 1);
        result.push((kind, payload[start..start + size].to_vec()));
        pos = start + size;
    }
    result
}

fn string(data: &[u8], pos: usize) -> (String, usize) {
    let (size, pos) = len(data, pos);
    (String::from_utf8(data[pos..pos + size].to_vec()).unwrap(), pos + size)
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

/// The native LTO adapter beside bald, when it is built.
pub(crate) fn lto_adapter() -> Option<PathBuf> {
    let path = bald_test_support_base::bald_executable().with_file_name(bald_test_support_lto::HELPER_FILE_NAME);
    path.is_file().then_some(path)
}

pub(crate) fn os(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}
