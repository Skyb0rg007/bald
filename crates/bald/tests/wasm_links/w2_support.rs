//! A scratch harness of C and assembly objects linked by bald and the
//! reference wasm-ld, with the module readers its tests share.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_wasm_objects::Linker;
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub(crate) const BALD: Linker = Linker::Bald;
pub(crate) const LLD: Linker = Linker::Lld;

/// Like wasm-ld, bald reports undefined symbols in `--shared` and `--pie`
/// links; tests that expect the loader to supply them ask for it.
pub(crate) const IMPORT_DYNAMIC: &str = "--unresolved-symbols=import-dynamic";

/// A finished command.
pub(crate) struct Out {
    pub(crate) ok: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs `program` with `args` in `cwd` (or the current directory).
pub(crate) fn tool_in(mut command: Command, args: &[&str], cwd: Option<&Path>) -> Out {
    command.args(args).env("LLVM_DISABLE_SYMBOLIZATION", "1");
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command.output().unwrap();
    Out {
        ok: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Runs `program` with `args`, which must succeed.
pub(crate) fn tool(program: &str, args: &[&str]) -> Out {
    let out = tool_in(Command::new(program), args, None);
    assert!(out.ok, "{program} {args:?}: {}{}", out.stdout, out.stderr);
    out
}

pub(crate) struct W {
    dir: tempfile::TempDir,
    partials: Cell<u32>,
}

impl W {
    /// A scratch directory when clang, llvm-ar, Node, `tools` and the
    /// reference wasm-ld exist.
    pub(crate) fn new(tools: &[&str]) -> Option<Self> {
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

    pub(crate) fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_owned()
    }

    /// Compiles `source`, written to `file`, with `compiler` and `args`
    /// into an object named after the file.
    pub(crate) fn compile_with(&self, compiler: &str, file: &str, source: &str, args: &[&str]) -> String {
        let path = self.path(file);
        if let Some(parent) = Path::new(&path).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, source).unwrap();
        let object = Path::new(&path).with_extension("o").to_str().unwrap().to_owned();
        tool(compiler, &[args, &["-c", &path, "-o", &object]].concat());
        object
    }

    /// Compiles C `source` at -O1 for wasm32 with function and data
    /// sections into `name.o`; later `flags` win.
    pub(crate) fn obj(&self, name: &str, source: &str, flags: &[&str]) -> String {
        self.obj_with("clang", name, source, flags)
    }

    pub(crate) fn obj_with(&self, compiler: &str, name: &str, source: &str, flags: &[&str]) -> String {
        let base = ["--target=wasm32-unknown-unknown", "-O1", "-ffunction-sections", "-fdata-sections"];
        self.compile_with(compiler, &format!("{name}.c"), source, &[&base[..], flags].concat())
    }

    /// Assembles `source` for wasm32 with `flags` into `name.o`.
    pub(crate) fn assembled(&self, name: &str, source: &str, flags: &[&str]) -> String {
        self.compile_with("clang", &format!("{name}.s"), source, &[&["--target=wasm32"][..], flags].concat())
    }

    /// Runs llvm-ar with `args` in the scratch directory.
    pub(crate) fn ar(&self, args: &[&str]) {
        let out = tool_in(Command::new("llvm-ar"), args, Some(self.dir()));
        assert!(out.ok, "llvm-ar {args:?}: {}", out.stderr);
    }

    /// Archives `members` with `llvm-ar rcs` into a fresh `name`.
    pub(crate) fn archive(&self, name: &str, members: &[&str]) -> String {
        let path = self.path(name);
        let _ = std::fs::remove_file(&path);
        self.ar(&[&["rcs", &path][..], members].concat());
        path
    }

    /// Runs `linker` with `args` in the scratch directory.
    pub(crate) fn try_run(&self, linker: Linker, args: &[&str]) -> Out {
        tool_in(linker.command(), args, Some(self.dir()))
    }

    /// Runs `linker` with `args`, which must succeed.
    pub(crate) fn run(&self, linker: Linker, args: &[&str]) -> Out {
        let out = self.try_run(linker, args);
        assert!(out.ok, "{linker:?} {args:?}: {}", out.stderr);
        out
    }

    /// Runs `linker` with `args`, which must fail.
    pub(crate) fn fail(&self, linker: Linker, args: &[&str]) -> Out {
        let out = self.try_run(linker, args);
        assert!(!out.ok, "{linker:?} {args:?} succeeded");
        out
    }

    /// Links `--no-entry`, `flags` and `inputs` into `bald.wasm` or
    /// `lld.wasm`.
    pub(crate) fn link(&self, inputs: &[&str], flags: &[&str], linker: Linker) -> String {
        let out = self.path(if linker == BALD { "bald.wasm" } else { "lld.wasm" });
        self.run(linker, &[&["--no-entry"], flags, inputs, &["-o", &out]].concat());
        out
    }

    /// Partially links `flags` and `inputs` into a new object.
    pub(crate) fn partial(&self, inputs: &[&str], flags: &[&str], linker: Linker) -> String {
        let index = self.partials.get();
        self.partials.set(index + 1);
        let out = self.path(&format!("partial{index}.o"));
        self.run(linker, &[&["-r"], flags, inputs, &["-o", &out]].concat());
        out
    }

    /// Links with each linker and checks what `expression` gives.
    pub(crate) fn compare(&self, inputs: &[&str], flags: &[&str], expression: &str, expected: Value) {
        self.compare_with(inputs, flags, expression, "{}", expected);
    }

    pub(crate) fn compare_with(
        &self,
        inputs: &[&str],
        flags: &[&str],
        expression: &str,
        imports: &str,
        expected: Value,
    ) {
        for linker in [BALD, LLD] {
            let out = self.link(inputs, flags, linker);
            assert_eq!(execute_with(&out, expression, imports), expected, "{linker:?} {flags:?}");
        }
    }
}

/// Instantiates the valid module `path` under Node and returns the JSON
/// value of `expression`, which sees the module as `m` and exports as `e`.
pub(crate) fn execute(path: &str, expression: &str) -> Value {
    execute_with(path, expression, "{}")
}

pub(crate) fn execute_with(path: &str, expression: &str, imports: &str) -> Value {
    let js = format!(
        "const bytes=require('fs').readFileSync(process.argv[1]);\
         if(!WebAssembly.validate(bytes))throw Error('invalid module');\
         const m=new WebAssembly.Module(bytes);\
         const e=new WebAssembly.Instance(m,{imports}).exports;\
         console.log(JSON.stringify({expression}));"
    );
    serde_json::from_str(&tool("node", &["-e", &js, path]).stdout).unwrap()
}

/// Loads the side module `path` twice, at memory bases 4096 and 8192 and
/// table bases 16 and 32, as `a` and `b`, and returns the JSON value of
/// `expression`. Function imports the host lacks return 0; GOT entries
/// point at the module's own exports.
pub(crate) fn shared_execute(path: &str, expression: &str) -> Value {
    let js = r#"const fs = require('fs');
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const host = new WebAssembly.Instance(new WebAssembly.Module(Uint8Array.from([0,97,115,109,1,0,0,0,1,6,1,96,1,127,1,127,
  3,2,1,0,7,12,1,8,99,97,108,108,98,97,99,107,0,0,10,9,1,7,0,32,0,65,1,116,11]))).exports;
const memory = new WebAssembly.Memory({initial:4});
const table = new WebAssembly.Table({initial:128, element:'anyfunc'});
table.set(1,host.callback);
new DataView(memory.buffer).setInt32(1024,10,true);
function load(base,tableBase) {
 const imports = {env:{memory,__indirect_function_table:table,callback:host.callback,
   __memory_base:base,__table_base:tableBase,__table_base32:tableBase,
   __stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},250000)},'GOT.mem':{},'GOT.func':{}};
 for(const i of WebAssembly.Module.imports(module)) {
  if(i.module==='env' && i.kind==='function' && !(i.name in imports.env)) imports.env[i.name]=()=>0;
  if(i.module.startsWith('GOT.')) imports[i.module][i.name]=new WebAssembly.Global({value:'i32',mutable:true},0);
 }
 const e = new WebAssembly.Instance(module,imports).exports;
 for(const [name,g] of Object.entries(imports['GOT.mem']))
   g.value = name==='external'?1024:(e[name]?base+Number(e[name].value):0);
 let next=100;
 for(const [name,g] of Object.entries(imports['GOT.func'])) {
  if(name==='callback') g.value=1;
  else if(!e[name]) g.value=0;
  else { table.set(next,e[name]); g.value=next++; }
 }
 e.__wasm_apply_data_relocs?.(); e.__wasm_call_ctors?.();
 return e;
}
const a=load(4096,16),b=load(8192,32);
console.log(JSON.stringify(EXPRESSION));"#
        .replace("EXPRESSION", expression);
    serde_json::from_str(&tool("node", &["-e", &js, path]).stdout).unwrap()
}

/// The LEB128 value at `pos`, and the following position.
pub(crate) fn read_leb(data: &[u8], mut pos: usize, signed: bool) -> (i64, usize) {
    let (mut value, mut shift) = (0i64, 0);
    loop {
        let byte = data[pos];
        pos += 1;
        value |= i64::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            if signed && byte & 64 != 0 && shift < 64 {
                value -= 1 << shift;
            }
            return (value, pos);
        }
    }
}

pub(crate) fn uleb(data: &[u8], pos: usize) -> (usize, usize) {
    let (value, pos) = read_leb(data, pos, false);
    (value as usize, pos)
}

/// `(id, payload)` for each section of a binary module.
pub(crate) fn sections(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut pos = 8;
    let mut out = Vec::new();
    while pos < data.len() {
        let kind = data[pos];
        let (size, start) = uleb(data, pos + 1);
        out.push((kind, &data[start..start + size]));
        pos = start + size;
    }
    out
}

/// `(name, payload)` for each custom section of `data`.
pub(crate) fn custom_sections(data: &[u8]) -> Vec<(String, &[u8])> {
    sections(data)
        .into_iter()
        .filter(|(kind, _)| *kind == 0)
        .map(|(_, payload)| {
            let (size, pos) = uleb(payload, 0);
            (String::from_utf8_lossy(&payload[pos..pos + size]).into_owned(), &payload[pos + size..])
        })
        .collect()
}

pub(crate) fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// Skips an import at `pos`; its kind and the following position.
pub(crate) fn skip_import(payload: &[u8], mut pos: usize) -> (u8, usize) {
    for _ in 0..2 {
        let (length, at) = uleb(payload, pos);
        pos = at + length;
    }
    let kind = payload[pos];
    pos += 1;
    match kind {
        0 => pos = uleb(payload, pos).1,
        1 | 2 => {
            pos += usize::from(kind == 1);
            let (flags, at) = uleb(payload, pos);
            pos = at;
            for _ in 0..if flags & 1 != 0 { 2 } else { 1 } {
                pos = uleb(payload, pos).1;
            }
            if kind == 2 && flags & 8 != 0 {
                pos = uleb(payload, pos).1;
            }
        }
        3 => pos += 2,
        4 => pos = uleb(payload, pos + 1).1,
        _ => panic!("import kind {kind}"),
    }
    (kind, pos)
}

/// The flags, minimum, maximum and page-size exponent of the module's
/// (imported) memory.
pub(crate) fn memory_limits(path: &str, imported: bool) -> (usize, usize, Option<usize>, usize) {
    let data = read(path);
    for (kind, payload) in sections(&data) {
        if kind != if imported { 2 } else { 5 } {
            continue;
        }
        let (count, mut pos) = uleb(payload, 0);
        if imported {
            let mut found = false;
            for _ in 0..count {
                let (import, next) = skip_import(payload, pos);
                if import == 2 {
                    for _ in 0..2 {
                        let (length, at) = uleb(payload, pos);
                        pos = at + length;
                    }
                    pos += 1;
                    found = true;
                    break;
                }
                pos = next;
            }
            if !found {
                break;
            }
        }
        let (flags, at) = uleb(payload, pos);
        let (minimum, mut at) = uleb(payload, at);
        let maximum = (flags & 1 != 0).then(|| {
            let (maximum, next) = uleb(payload, at);
            at = next;
            maximum
        });
        let exponent = if flags & 8 != 0 { uleb(payload, at).0 } else { 16 };
        return (flags, minimum, maximum, exponent);
    }
    panic!("missing memory");
}

/// The module's function imports as `module.name`.
pub(crate) fn function_imports(path: &str) -> Vec<String> {
    let js = "console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(\
              require('fs').readFileSync(process.argv[1]))).filter(i=>i.kind==='function').map(i=>i.module+'.'+i.name)))";
    serde_json::from_str(&tool("node", &["-e", js, path]).stdout).unwrap()
}

/// The function subsection of the module's name section.
pub(crate) fn function_names(path: &str) -> BTreeMap<u64, String> {
    bald_test_support_wasm_reader::function_names(&read(path)).into_iter().collect()
}

/// Section `id`'s payload, which must exist.
pub(crate) fn section_payload(data: &[u8], id: u8) -> Vec<u8> {
    sections(data).into_iter().find(|(kind, _)| *kind == id).map(|(_, p)| p.to_vec()).unwrap()
}

/// The major version of the clang on PATH.
pub(crate) fn clang_major() -> u32 {
    let version = tool("clang", &["--version"]).stdout;
    let at = version.find("clang version ").unwrap() + "clang version ".len();
    version[at..].split('.').next().unwrap().parse().unwrap()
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
    if wide && clang_major() < 19 { vec![BALD] } else { vec![BALD, LLD] }
}

/// The `-mwasm64` link flag and `--target=wasm64` compile flag for `wide`.
pub(crate) fn width(wide: bool) -> (&'static [&'static str], &'static [&'static str]) {
    if wide { (&["-mwasm64"], &["--target=wasm64"]) } else { (&[], &[]) }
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

/// Whether bald finds the LLVM resolution worker (the native LTO helper),
/// building it beside bald when an LLVM toolchain allows.
pub(crate) fn lto_helper() -> bool {
    bald_test_support_lto::helper::native_helper(&bald_test_support_base::bald_executable()).is_some()
}
