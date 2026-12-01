//! Raw Wasm relocatable objects for link tests, linked by bald or the
//! reference wasm-ld and run under Node.

pub mod gc_links;
pub mod gc_objects;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_wasm_binary::binary;
use serde_json::Value;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub const I32_RESULT: &[u8] = b"\x60\x00\x01\x7f";
pub const PAD: &[u8] = b"\x80\x80\x80\x80\x00";
const MAGIC: &[u8] = b"\0asm\x01\0\0\0";

pub fn u(n: u32) -> Vec<u8> {
    let mut out = Vec::new();
    binary::uint(&mut out, n);
    out
}

pub fn name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    binary::name(&mut out, text);
    out
}

pub fn blob(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    binary::blob(&mut out, bytes);
    out
}

pub fn vec<T: AsRef<[u8]>>(items: &[T]) -> Vec<u8> {
    let mut out = u(items.len() as u32);
    for item in items {
        out.extend_from_slice(item.as_ref());
    }
    out
}

pub fn section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    binary::section(&mut out, id, payload);
    out
}

pub fn cat(pieces: &[&[u8]]) -> Vec<u8> {
    pieces.concat()
}

/// A ULEB at `pos`, and the position after it.
pub fn read_u(data: &[u8], mut pos: usize) -> (u32, usize) {
    let (mut value, mut shift) = (0u32, 0);
    loop {
        let byte = data[pos];
        pos += 1;
        value |= u32::from(byte & 127) << shift;
        if byte < 128 {
            return (value, pos);
        }
        shift += 7;
    }
}

/// An import: symbol, symbol kind (0 function, 2 global, 4 tag, 5 table),
/// module, field and type bytes.
pub type Import<'a> = (&'a str, u8, &'a str, &'a str, &'a [u8]);
/// A data segment: optional symbol, segment name, flags, bytes, passive.
pub type Data<'a> = (Option<&'a str>, &'a str, u32, &'a [u8], bool);

/// An object's contents. Functions are (symbol, type index, body) and
/// globals (symbol, type bytes, initializer).
#[derive(Default)]
pub struct Object<'a> {
    pub types: &'a [&'a [u8]],
    pub imports: &'a [Import<'a>],
    pub functions: &'a [(&'a str, u32, &'a [u8])],
    pub globals: &'a [(&'a str, &'a [u8], &'a [u8])],
    pub data: &'a [Data<'a>],
    pub elements: &'a [&'a [u8]],
    pub custom: &'a [(&'a str, &'a [u8])],
    pub features: &'a [&'a str],
    pub memory64: bool,
}

pub type Parts = Vec<(u8, Vec<u8>)>;

pub fn parts(path: &Path) -> Parts {
    let data = std::fs::read(path).unwrap();
    let mut pos = 8;
    let mut result = Vec::new();
    while pos < data.len() {
        let kind = data[pos];
        let (size, start) = read_u(&data, pos + 1);
        pos = start + size as usize;
        result.push((kind, data[start..pos].to_vec()));
    }
    result
}

pub fn write(path: &Path, parts: &[(u8, Vec<u8>)]) {
    let mut out = MAGIC.to_vec();
    for (kind, payload) in parts {
        out.extend(section(*kind, payload));
    }
    std::fs::write(path, out).unwrap();
}

/// Is `payload` the custom section `label`?
pub fn is_custom(kind: u8, payload: &[u8], label: &str) -> bool {
    kind == 0 && payload.starts_with(&name(label))
}

/// The index of custom section `label` among `path`'s sections.
pub fn custom_index(path: &Path, label: &str) -> u32 {
    parts(path).iter().position(|(k, p)| is_custom(*k, p, label)).unwrap() as u32
}

/// The concatenated payloads of the custom sections named `label`.
pub fn custom(path: &Path, label: &str) -> Vec<u8> {
    let prefix = name(label).len();
    parts(path).iter().filter(|(k, p)| is_custom(*k, p, label)).flat_map(|(_, p)| p[prefix..].to_vec()).collect()
}

/// Appends a `reloc.` section for the section `index`.
fn relocate_index(path: &Path, index: usize, records: &[&[u8]]) {
    let mut parts = parts(path);
    parts.push((0, cat(&[&name("reloc.test"), &u(index as u32), &vec(records)])));
    write(path, &parts);
}

/// Adds relocation `records` against the first section with `id`.
pub fn relocate(path: &Path, id: u8, records: &[&[u8]]) {
    relocate_index(path, parts(path).iter().position(|(k, _)| *k == id).unwrap(), records);
}

/// Adds relocation `records` against custom section `label`.
pub fn relocate_custom(path: &Path, label: &str, records: &[&[u8]]) {
    relocate_index(path, custom_index(path, label) as usize, records);
}

/// Replaces the symbol table of `path`'s linking section.
pub fn symbols<T: AsRef<[u8]>>(path: &Path, symbols: &[T]) {
    let header = name("linking").len() + 1;
    let rewritten: Parts = parts(path)
        .into_iter()
        .map(|(kind, payload)| {
            if !is_custom(kind, &payload, "linking") {
                return (kind, payload);
            }
            let mut metadata = payload[..header].to_vec();
            let mut pos = header;
            while pos < payload.len() {
                let tag = payload[pos];
                let (size, start) = read_u(&payload, pos + 1);
                pos = start + size as usize;
                metadata.extend(section(tag, &if tag == 8 { vec(symbols) } else { payload[start..pos].to_vec() }));
            }
            (kind, metadata)
        })
        .collect();
    write(path, &rewritten);
}

/// Inserts section `id` with `payload` at position `at` among the sections.
pub fn insert_section(path: &Path, at: usize, id: u8, payload: Vec<u8>) {
    let mut parts = parts(path);
    parts.insert(at, (id, payload));
    write(path, &parts);
}

/// The Wasm linkers under comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linker {
    Bald,
    Lld,
}

pub const LINKERS: [Linker; 2] = [Linker::Bald, Linker::Lld];

/// Partial-link producer sequences: none, then one and two partial links by
/// each linker.
pub const PRODUCER_SEQUENCES: [&[Linker]; 7] = [
    &[],
    &[Linker::Bald],
    &[Linker::Lld],
    &[Linker::Bald, Linker::Bald],
    &[Linker::Bald, Linker::Lld],
    &[Linker::Lld, Linker::Bald],
    &[Linker::Lld, Linker::Lld],
];

impl Linker {
    pub fn command(self) -> Command {
        match self {
            Linker::Bald => {
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "0").args(["-flavor", "wasm"]);
                command
            }
            Linker::Lld => Command::new(reference_lld_path(Flavor::WasmLd)),
        }
    }
}

fn run(command: &mut Command) -> Output {
    command.output().unwrap()
}

/// Whether Node runs memory64 and table64 modules (Node 24 or later).
pub fn node_runs_wasm64() -> bool {
    let version =
        Command::new("node").arg("--version").output().map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let major = version.ok().and_then(|v| v.trim().trim_start_matches('v').split('.').next()?.parse::<u32>().ok());
    let runs = major.is_some_and(|major| major >= 24);
    if !runs {
        eprintln!("skipping: memory64 and table64 modules need Node 24 or later");
    }
    runs
}

/// A scratch directory of objects and outputs.
pub struct Scratch {
    dir: tempfile::TempDir,
}

impl Scratch {
    /// A scratch directory when Node, `tools` and (if `reference`) the
    /// reference wasm-ld exist.
    pub fn new(tools: &[&str], reference: bool) -> Option<Self> {
        for tool in ["node"].iter().chain(tools) {
            if !available(tool) {
                eprintln!("skipping: {tool} not available");
                return None;
            }
        }
        if reference && !reference_lld_path(Flavor::WasmLd).exists() {
            eprintln!("skipping: reference wasm-ld not available");
            return None;
        }
        Some(Scratch { dir: tempfile::tempdir().unwrap() })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Writes `label.o` with `spec`'s sections, symbol table and segment info.
    pub fn object(&self, label: &str, spec: &Object) -> PathBuf {
        let mut parts: Parts = vec![(1, vec(spec.types))];
        let mut symbols = Vec::new();
        let mut counts = [0u32; 6];
        let mut entries = Vec::new();
        for &(symbol, kind, module, field, ty) in spec.imports {
            let import_kind = [0, 0, 3, 0, 4, 1][kind as usize];
            entries.push(cat(&[&name(module), &name(field), &[import_kind], ty]));
            symbols.push(cat(&[&[kind], &u(0xd0), &u(counts[kind as usize]), &name(symbol)]));
            counts[kind as usize] += 1;
        }
        if !spec.data.is_empty() {
            entries.push(cat(&[&name("env"), &name("__linear_memory"), &[2, if spec.memory64 { 4 } else { 0 }, 0]]));
        }
        if !entries.is_empty() {
            parts.push((2, vec(&entries)));
        }
        if !spec.functions.is_empty() {
            parts.push((3, vec(&spec.functions.iter().map(|f| u(f.1)).collect::<Vec<_>>())));
        }
        if !spec.globals.is_empty() {
            parts.push((6, vec(&spec.globals.iter().map(|g| cat(&[g.1, g.2])).collect::<Vec<_>>())));
        }
        for (i, f) in spec.functions.iter().enumerate() {
            symbols.push(cat(&[b"\0\0", &u(counts[0] + i as u32), &name(f.0)]));
        }
        for (i, g) in spec.globals.iter().enumerate() {
            symbols.push(cat(&[b"\x02\0", &u(counts[2] + i as u32), &name(g.0)]));
        }
        if !spec.elements.is_empty() {
            parts.push((9, vec(spec.elements)));
        }
        if !spec.data.is_empty() {
            parts.push((12, u(spec.data.len() as u32)));
        }
        if !spec.functions.is_empty() {
            parts.push((10, vec(&spec.functions.iter().map(|f| blob(f.2)).collect::<Vec<_>>())));
        }
        if !spec.data.is_empty() {
            let mut segments = Vec::new();
            for (i, &(symbol, _, flags, payload, passive)) in spec.data.iter().enumerate() {
                let head: &[u8] = match (passive, spec.memory64) {
                    (true, _) => b"\x01",
                    (false, true) => b"\0\x42\0\x0b",
                    (false, false) => b"\0\x41\0\x0b",
                };
                segments.push(cat(&[head, &blob(payload)]));
                if let Some(symbol) = symbol {
                    let tls = if flags & 2 != 0 { 0x100 } else { 0 };
                    symbols.push(cat(&[
                        b"\x01",
                        &u(tls),
                        &name(symbol),
                        &u(i as u32),
                        b"\0",
                        &u(payload.len() as u32),
                    ]));
                }
            }
            parts.push((11, vec(&segments)));
        }
        for &(label, payload) in spec.custom {
            parts.push((0, cat(&[&name(label), payload])));
        }
        let mut metadata = cat(&[&name("linking"), b"\x02", &section(8, &vec(&symbols))]);
        if !spec.data.is_empty() {
            let info: Vec<_> = spec.data.iter().map(|d| cat(&[&name(d.1), b"\0", &u(d.2)])).collect();
            metadata.extend(section(5, &vec(&info)));
        }
        parts.push((0, metadata));
        if !spec.features.is_empty() {
            let features: Vec<_> = spec.features.iter().map(|f| cat(&[b"+", &name(f)])).collect();
            parts.push((0, cat(&[&name("target_features"), &vec(&features)])));
        }
        let path = self.path(&format!("{label}.o"));
        write(&path, &parts);
        path
    }

    /// An object whose `metadata` custom section holds `payload` in COMDAT
    /// `group`.
    pub fn comdat(&self, label: &str, payload: &[u8], group: &str) -> PathBuf {
        let obj = self.object(label, &Object { custom: &[("metadata", payload)], ..Object::default() });
        let index = custom_index(&obj, "metadata");
        let comdat = section(7, &vec(&[cat(&[&name(group), b"\0", &vec(&[cat(&[b"\x05", &u(index)])])])]));
        let parts: Parts = parts(&obj)
            .into_iter()
            .map(|(k, p)| if is_custom(k, &p, "linking") { (k, cat(&[&p, &comdat])) } else { (k, p) })
            .collect();
        write(&obj, &parts);
        obj
    }

    /// Compiles C `source` at -O1 for wasm32 into `label.o`.
    pub fn compile(&self, label: &str, source: &str, flags: &[&str]) -> PathBuf {
        let c = self.path(&format!("{label}.c"));
        std::fs::write(&c, source).unwrap();
        let object = c.with_extension("o");
        let output = run(Command::new("clang")
            .args(["--target=wasm32", "-O1", "-c"])
            .arg(&c)
            .arg("-o")
            .arg(&object)
            .args(flags));
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        object
    }

    /// Archives `members` into `label`.
    pub fn archive(&self, label: &str, members: &[PathBuf]) -> PathBuf {
        let lib = self.path(label);
        let output = run(Command::new("llvm-ar").arg("rcs").arg(&lib).args(members));
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        lib
    }

    pub fn try_link(&self, linker: Linker, objects: &[PathBuf], flags: &[&str], output: &str) -> Output {
        let out = self.path(output);
        run(linker.command().arg("--no-entry").args(flags).args(objects).arg("-o").arg(out))
    }

    /// Partially links `inputs` once by each linker of `stages`, in order.
    pub fn partials(&self, inputs: &[PathBuf], stages: &[Linker]) -> Vec<PathBuf> {
        let mut inputs = inputs.to_vec();
        for (index, &linker) in stages.iter().enumerate() {
            inputs = vec![self.link_with(linker, &inputs, &["-r"], &format!("stage{index}.o"))];
        }
        inputs
    }

    /// Links `objects` into `output`, which must succeed.
    pub fn link_with(&self, linker: Linker, objects: &[PathBuf], flags: &[&str], output: &str) -> PathBuf {
        let result = self.try_link(linker, objects, flags, output);
        assert!(result.status.success(), "{linker:?} {flags:?}: {}", String::from_utf8_lossy(&result.stderr));
        self.path(output)
    }

    pub fn link(&self, objects: &[PathBuf], flags: &[&str], output: &str) -> PathBuf {
        self.link_with(Linker::Bald, objects, flags, output)
    }

    /// The diagnostics of a link that must fail without a panic or touching
    /// the previous `out.wasm`.
    pub fn link_error_with(&self, linker: Linker, objects: &[PathBuf], flags: &[&str]) -> String {
        let out = self.path("out.wasm");
        std::fs::write(&out, b"previous").unwrap();
        let result = self.try_link(linker, objects, flags, "out.wasm");
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!result.status.success(), "{linker:?} {flags:?} succeeded");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(std::fs::read(&out).unwrap(), b"previous", "{linker:?} {flags:?} replaced the output");
        stderr
    }

    pub fn link_error(&self, objects: &[PathBuf], flags: &[&str]) -> String {
        self.link_error_with(Linker::Bald, objects, flags)
    }

    /// Links with bald's cache in `label.cache`, then again uncached; both
    /// outputs must match. Returns the cached output and its `--stats` log.
    pub fn warm(&self, objects: &[PathBuf], flags: &[&str], label: &str) -> (PathBuf, String) {
        let out = self.path(&format!("{label}.wasm"));
        let fresh = self.path("scratch").join(format!("{label}.wasm"));
        std::fs::create_dir_all(fresh.parent().unwrap()).unwrap();
        let mut log = String::new();
        for (path, cache) in [(&out, self.path(&format!("{label}.cache"))), (&fresh, PathBuf::from("0"))] {
            let mut command = Linker::Bald.command();
            command.env("BALD_CACHE", cache).args(["--no-entry", "--stats"]).args(flags).args(objects);
            let result = run(command.arg("-o").arg(path));
            let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
            assert!(result.status.success(), "{flags:?}: {stderr}");
            if log.is_empty() {
                log = stderr;
            }
        }
        assert!(std::fs::read(&out).unwrap() == std::fs::read(&fresh).unwrap(), "{log}");
        (out, log)
    }
}

/// Instantiates `path` with `imports` (JS) under Node and returns the JSON
/// value of `expression`, which sees the module as `m` and exports as `e`.
pub fn execute(path: &Path, expression: &str, imports: &str) -> Value {
    let js = format!(
        "const m=new WebAssembly.Module(require(\"fs\").readFileSync(process.argv[1]));\
         const e=new WebAssembly.Instance(m,{imports}).exports;\
         console.log(JSON.stringify({expression}));"
    );
    let result = run(Command::new("node").arg("-e").arg(js).arg(path));
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    serde_json::from_slice(&result.stdout).unwrap()
}

/// The import field names of the module `path`, given `imports`.
pub fn import_names(path: &Path, imports: &str) -> Vec<String> {
    let value = execute(path, "WebAssembly.Module.imports(m)", imports);
    value.as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap().to_owned()).collect()
}

/// Does calling `call` (JS) on `path`'s instance trap?
pub fn traps(path: &Path, call: &str, imports: &str) -> bool {
    let expression =
        format!("(()=>{{try{{{call};return false}}catch(x){{return x instanceof WebAssembly.RuntimeError}}}})()");
    execute(path, &expression, imports) == Value::Bool(true)
}

/// Does Node validate the module at `path`?
pub fn validates(path: &Path) -> bool {
    let js = "console.log(WebAssembly.validate(require(\"fs\").readFileSync(process.argv[1])))";
    let result = run(Command::new("node").arg("-e").arg(js).arg(path));
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    match String::from_utf8_lossy(&result.stdout).trim() {
        "true" => true,
        "false" => false,
        other => panic!("{other}"),
    }
}
