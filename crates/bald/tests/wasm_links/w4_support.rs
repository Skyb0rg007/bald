//! A scratch harness of C and assembly objects linked by bald and the
//! reference wasm-ld, run under Node.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_wasm_objects::Linker;
use bald_test_support_wasm_objects::node_runs_wasm64;
use bald_test_support_wasm_objects::parts;
use bald_test_support_wasm_objects::read_u;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) use bald_test_support_wasm_objects::LINKERS;

/// Like wasm-ld, bald reports undefined symbols in `--shared` and `--pie`
/// links; tests that expect the loader to supply them ask for it.
pub(crate) const IMPORT_DYNAMIC: &str = "--unresolved-symbols=import-dynamic";

/// A JS expression that calls `call` and reports whether it trapped.
pub(crate) fn trapped(call: &str) -> String {
    format!("(()=>{{try{{{call};return false}}catch(x){{return x instanceof WebAssembly.RuntimeError}}}})()")
}

pub(crate) struct W4 {
    dir: tempfile::TempDir,
}

impl W4 {
    /// A scratch directory when clang, Node, `tools` and the reference
    /// wasm-ld exist.
    pub(crate) fn new(tools: &[&str]) -> Option<Self> {
        for tool in ["clang", "node"].iter().chain(tools) {
            if !available(tool) {
                eprintln!("skipping: {tool} not available");
                return None;
            }
        }
        if !reference_lld_path(Flavor::WasmLd).exists() {
            eprintln!("skipping: reference wasm-ld not available");
            return None;
        }
        Some(W4 { dir: tempfile::tempdir().unwrap() })
    }

    /// Like `new`, but also needs Node to run memory64 modules.
    pub(crate) fn wide(tools: &[&str]) -> Option<Self> {
        let scratch = W4::new(tools)?;
        node_runs_wasm64().then_some(scratch)
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Compiles `source`, written to `file`, with clang `args` into an
    /// object named after the file.
    pub(crate) fn compile(&self, file: &str, source: &str, args: &[&str]) -> PathBuf {
        let path = self.path(file);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        let output = Command::new("clang").args(args).arg("-c").arg(&path).arg("-o").arg(&object).output().unwrap();
        assert!(output.status.success(), "{file}: {}", String::from_utf8_lossy(&output.stderr));
        object
    }

    /// Compiles C `source` at -O1 for wasm32 with function and data
    /// sections; later `flags` win.
    pub(crate) fn obj(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let mut args = vec!["--target=wasm32-unknown-unknown", "-O1", "-ffunction-sections", "-fdata-sections"];
        args.extend(flags);
        self.compile(&format!("{name}.c"), source, &args)
    }

    /// Assembles `source` for wasm32; later `flags` win.
    pub(crate) fn assembled(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let mut args = vec!["--target=wasm32"];
        args.extend(flags);
        self.compile(&format!("{name}.s"), source, &args)
    }

    pub(crate) fn archive(&self, name: &str, members: &[PathBuf]) -> PathBuf {
        let path = self.path(name);
        let output = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        path
    }

    /// Runs `linker` with exactly `args`.
    pub(crate) fn raw(&self, linker: Linker, args: &[&dyn AsRef<OsStr>]) -> Output {
        linker.command().args(args).current_dir(self.dir.path()).output().unwrap()
    }

    /// Runs `linker --no-entry flags inputs -o output`.
    pub(crate) fn try_link(&self, linker: Linker, inputs: &[PathBuf], flags: &[&str], output: &Path) -> Output {
        let mut command = linker.command();
        command.arg("--no-entry").args(flags).args(inputs).arg("-o").arg(output);
        command.current_dir(self.dir.path()).output().unwrap()
    }

    /// Links into `bald.wasm` or `lld.wasm`, which must succeed.
    pub(crate) fn link(&self, inputs: &[PathBuf], flags: &[&str], linker: Linker) -> PathBuf {
        let out = self.path(if linker == Linker::Bald { "bald.wasm" } else { "lld.wasm" });
        let result = self.try_link(linker, inputs, flags, &out);
        assert!(result.status.success(), "{linker:?} {flags:?}: {}", stderr(&result));
        out
    }

    /// Partially links `inputs` into a fresh `partialN.o`.
    pub(crate) fn partial(&self, inputs: &[PathBuf], flags: &[&str], linker: Linker) -> PathBuf {
        let mut index = 0;
        while self.path(&format!("partial{index}.o")).exists() {
            index += 1;
        }
        let out = self.path(&format!("partial{index}.o"));
        let result = linker.command().arg("-r").args(flags).args(inputs).arg("-o").arg(&out).output().unwrap();
        assert!(result.status.success(), "{linker:?} -r {flags:?}: {}", stderr(&result));
        out
    }

    /// Links with each linker and checks `expression`'s value.
    pub(crate) fn compare(&self, inputs: &[PathBuf], flags: &[&str], expression: &str, expected: Value, imports: &str) {
        self.compare_with(&LINKERS, inputs, flags, expression, expected, imports);
    }

    pub(crate) fn compare_with(
        &self,
        linkers: &[Linker],
        inputs: &[PathBuf],
        flags: &[&str],
        expression: &str,
        expected: Value,
        imports: &str,
    ) {
        for &linker in linkers {
            let out = self.link(inputs, flags, linker);
            assert_eq!(execute(&out, expression, imports), expected, "{linker:?} {flags:?}");
        }
    }

    /// Loads the side module `path` twice into one memory and table, at
    /// memory bases 4096 (`a`) and 8192 (`b`), as a dynamic loader would,
    /// and returns `expression`'s value. `overrides` maps GOT.mem names to
    /// addresses.
    pub(crate) fn shared_execute(&self, path: &Path, expression: &str, wide: bool, initial_fill: u8) -> Value {
        let saved = self.path("side-module.wasm");
        std::fs::copy(path, &saved).unwrap();
        let helper = self.obj("host_callback", "int callback(int x) { return x*2; }", &[]);
        let host = self.link(&[helper], &["--export=callback"], Linker::Lld);
        let table_wide = indirect_table_is_64(&saved);
        let js = SHARED_LOADER
            .replace("EXPRESSION", expression)
            .replace("MEMORY64", &wide.to_string())
            .replace("TABLE64", &table_wide.to_string())
            .replace("INITIAL_FILL", &initial_fill.to_string());
        node(&js, &[&saved, &host])
    }
}

const SHARED_LOADER: &str = r#"const fs = require('fs');
const host = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const wide=MEMORY64, ptr=n=>wide?BigInt(n):n, type=wide?'i64':'i32';
const memory = new WebAssembly.Memory({initial:wide?4n:4,...(wide?{address:'i64'}:{})});
new Uint8Array(memory.buffer).fill(INITIAL_FILL);
const tableWide=TABLE64, tableIndex=n=>tableWide?BigInt(n):n;
const table = new WebAssembly.Table({initial:tableWide?128n:128, element:'anyfunc',...(tableWide?{address:'i64'}:{})});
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
 for(const [name,g] of Object.entries(imports['GOT.mem']))
   g.value = ptr(name==='external'?1024:(e[name]?base+Number(e[name].value):0));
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
console.log(JSON.stringify(EXPRESSION));"#;

pub(crate) fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `js` under Node with `args` and returns its JSON output.
pub(crate) fn node(js: &str, args: &[&Path]) -> Value {
    let result = Command::new("node").arg("-e").arg(js).args(args).output().unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    serde_json::from_slice(&result.stdout).unwrap()
}

/// Validates and instantiates `path` with `imports` (JS) and returns the
/// value of `expression`, which sees the module as `m` and exports as `e`.
pub(crate) fn execute(path: &Path, expression: &str, imports: &str) -> Value {
    let js = format!(
        "const bytes=require('fs').readFileSync(process.argv[1]);\
         if(!WebAssembly.validate(bytes))throw Error('invalid module');\
         const m=new WebAssembly.Module(bytes);\
         const e=new WebAssembly.Instance(m,{imports}).exports;\
         console.log(JSON.stringify({expression}));"
    );
    node(&js, &[path])
}

/// `module.name:kind` of each import, in order, and the sorted export names.
pub(crate) fn listing(path: &Path) -> (Vec<String>, Vec<String>) {
    let js = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
              console.log(JSON.stringify([WebAssembly.Module.imports(m).map(i=>i.module+'.'+i.name+':'+i.kind),\
              WebAssembly.Module.exports(m).map(e=>e.name).sort()]))";
    serde_json::from_value(node(js, &[path])).unwrap()
}

/// `name:kind` of each export, sorted.
pub(crate) fn export_kinds(path: &Path) -> Vec<String> {
    let js = "console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(\
              require('fs').readFileSync(process.argv[1]))).map(e=>e.name+':'+e.kind).sort()))";
    serde_json::from_value(node(js, &[path])).unwrap()
}

/// The custom sections of `path` by name.
pub(crate) fn custom_sections(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut result = BTreeMap::new();
    for (kind, payload) in parts(path) {
        if kind == 0 {
            let (size, pos) = read_u(&payload, 0);
            let end = pos + size as usize;
            result.insert(String::from_utf8(payload[pos..end].to_vec()).unwrap(), payload[end..].to_vec());
        }
    }
    result
}

/// The payload of the first section `id` of `path`.
pub(crate) fn payload(path: &Path, id: u8) -> Vec<u8> {
    parts(path).into_iter().find(|(kind, _)| *kind == id).unwrap().1
}

/// The LEB128 value at `pos` and the following position.
pub(crate) fn read_leb(data: &[u8], mut pos: usize, signed: bool) -> (i128, usize) {
    let (mut value, mut shift) = (0i128, 0);
    loop {
        let byte = data[pos];
        pos += 1;
        value |= i128::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            if signed && byte & 64 != 0 {
                value -= 1 << shift;
            }
            return (value, pos);
        }
    }
}

/// Skips one import entry at `pos`; returns its kind and the next position.
pub(crate) fn skip_import(payload: &[u8], mut pos: usize) -> (u8, usize) {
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
                pos = read_leb(payload, pos, false).1;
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

/// Whether the imported `__indirect_function_table` is 64-bit.
pub(crate) fn indirect_table_is_64(path: &Path) -> bool {
    let Some((_, payload)) = parts(path).into_iter().find(|(kind, _)| *kind == 2) else { return false };
    let (count, mut pos) = read_u(&payload, 0);
    for _ in 0..count {
        let mut entry = pos;
        let mut field = Vec::new();
        for _ in 0..2 {
            let (length, next) = read_u(&payload, entry);
            field = payload[next..next + length as usize].to_vec();
            entry = next + length as usize;
        }
        if payload[entry] == 1 && field == b"__indirect_function_table" {
            assert_eq!(payload[entry + 1], 0x70);
            return read_u(&payload, entry + 2).0 & 4 != 0;
        }
        pos = skip_import(&payload, pos).1;
    }
    false
}

/// The clang major version.
pub(crate) fn clang_major() -> u32 {
    let output = Command::new("clang").arg("--version").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let version = text.split("clang version ").nth(1).unwrap();
    version.split('.').next().unwrap().trim().parse().unwrap()
}

/// The linkers whose wasm32 or wasm64 output a test can compare. LLVM 19
/// made wasm64 indirect function tables 64-bit in clang and wasm-ld
/// together; an older clang still wraps call_indirect indices to i32, so the
/// reference wasm-ld turns its objects into invalid wasm64 modules.
pub(crate) fn differential_linkers(wide: bool) -> Vec<Linker> {
    if wide && clang_major() < 19 { vec![Linker::Bald] } else { LINKERS.to_vec() }
}

/// Diagnostics with the linker-name and severity prefixes removed.
pub(crate) fn diagnostics(output: &Output) -> Vec<String> {
    stderr(output)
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
