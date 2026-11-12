//! Round-45 wasm-ld differential harness findings (scratchpad/harness/wasm): bald's wasm-ld personality
//! against the pinned LLD 23 wasm-ld, over exhaustive small link-line spaces of tiny freestanding C/C++
//! units, compared by run output under node, export/import lists, dylink.0 and the LTO resolution.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The harness loader (tools/wload.mjs): `env.pl(str)` starts an output line, `env.pr(str, int)` appends
/// ` k=v`; any other unresolved function import returns 707. PIC modules (the main module, then the shared
/// libraries given after it) get memory/table bases, and GOT.mem/GOT.func and function imports resolve to
/// the exports of all modules, main first. The libraries' constructors run first, then main's `_start`
/// (or, with `SHARED` set, its `__wasm_call_ctors` and `entry`). A trap prints `ERR <message>`.
const LOADER: &str = r#"
import fs from 'fs';
const out = [];
let cur = null;
const flush = () => { if (cur !== null) out.push(cur); cur = null; };
const files = process.argv.slice(2);
function leb(b, p) { let r = 0, s = 0, x; do { x = b[p.i++]; r |= (x & 0x7f) << s; s += 7; } while (x & 0x80); return r >>> 0; }
function dylink(buf) {
  const b = new Uint8Array(buf); const p = { i: 8 };
  const nm = () => { const n = leb(b, p); const s = Buffer.from(b.slice(p.i, p.i + n)).toString(); p.i += n; return s; };
  while (p.i < b.length) {
    const id = b[p.i++]; const sz = leb(b, p); const end = p.i + sz;
    if (id === 0) { const save = p.i; const n = nm(); if (n === 'dylink.0') {
      const r = { mem: 0, memalign: 0, tab: 0 };
      while (p.i < end) { const sub = b[p.i++]; const ssz = leb(b, p); const se = p.i + ssz;
        if (sub === 1) { r.mem = leb(b, p); r.memalign = leb(b, p); r.tab = leb(b, p); }
        p.i = se; }
      return r; } p.i = save; }
    p.i = end;
  }
  return null;
}
try {
  const shm = !!process.env.SHM;
  let mem = new WebAssembly.Memory(shm ? { initial: 32, maximum: 256, shared: true } : { initial: 32 });
  const tbl = new WebAssembly.Table({ initial: 1, element: 'anyfunc' });
  const sp = new WebAssembly.Global({ value: 'i32', mutable: true }, 32 * 65536 - 16);
  const syms = new Map();
  const gotMem = new Map(), gotFunc = new Map();
  let memTop = 1024;
  const mods = [];
  for (const f of files) {
    const buf = fs.readFileSync(f); const dl = dylink(buf) || { mem: 0, memalign: 0, tab: 0 };
    const align = 1 << dl.memalign; memTop = (memTop + align - 1) & ~(align - 1);
    const memBase = memTop; memTop += dl.mem;
    const tabBase = tbl.length; if (dl.tab) tbl.grow(dl.tab);
    mods.push({ f, buf, dl, memBase, tabBase, mref: { m: null } });
  }
  const getG = (map, n) => { if (!map.has(n)) map.set(n, new WebAssembly.Global({ value: 'i32', mutable: true }, 0)); return map.get(n); };
  const str = (m, p) => { const b = new Uint8Array(m.buffer); let s = ''; while (b[p]) s += String.fromCharCode(b[p++]); return s; };
  const insts = [];
  for (const m of mods) {
    const mod = new WebAssembly.Module(m.buf); const imports = {};
    for (const im of WebAssembly.Module.imports(mod)) {
      imports[im.module] ??= {}; let v;
      if (im.module === 'GOT.mem') v = getG(gotMem, im.name);
      else if (im.module === 'GOT.func') v = getG(gotFunc, im.name);
      else if (im.kind === 'memory') { v = mem; m.mref.m = mem; }
      else if (im.kind === 'table') v = tbl;
      else if (im.kind === 'global') {
        if (im.name === '__stack_pointer') v = sp;
        else if (im.name === '__memory_base') v = new WebAssembly.Global({ value: 'i32' }, m.memBase);
        else if (im.name === '__table_base') v = new WebAssembly.Global({ value: 'i32' }, m.tabBase);
        else v = new WebAssembly.Global({ value: 'i32', mutable: false }, 0);
      } else if (im.kind === 'function') {
        const n = im.name, md = im.module;
        if (md === 'env' && n === 'pl') v = (p) => { flush(); cur = str(m.mref.m, p); };
        else if (md === 'env' && n === 'pr') v = (p, x) => { cur = (cur ?? '?') + ' ' + str(m.mref.m, p) + '=' + x; };
        else if (md === 'm' && n === 'ti') v = () => 777;
        else v = (...a) => { const s = syms.get(n); return s ? s(...a) : 707; };
      } else v = undefined;
      imports[im.module][im.name] = v;
    }
    const inst = new WebAssembly.Instance(mod, imports);
    if (inst.exports.memory instanceof WebAssembly.Memory) { m.mref.m = inst.exports.memory; if (insts.length === 0) mem = inst.exports.memory; }
    insts.push({ m, inst });
    for (const ex of WebAssembly.Module.exports(mod)) {
      const v = inst.exports[ex.name];
      if (ex.kind === 'function') { if (!syms.has(ex.name)) syms.set(ex.name, v); }
      else if (ex.kind === 'global' && !syms.has('$' + ex.name)) syms.set('$' + ex.name, { g: v, base: m.memBase });
    }
  }
  for (const [n, g] of gotMem) { const s = syms.get('$' + n); if (s) g.value = s.g.value + s.base; }
  for (const [n, g] of gotFunc) { const f = syms.get(n); if (!f) continue; const i = tbl.length; tbl.grow(1); tbl.set(i, f); g.value = i; }
  for (const { inst } of insts) { const e = inst.exports; if (e.__wasm_apply_data_relocs) e.__wasm_apply_data_relocs(); }
  for (const { inst } of insts.slice(1)) { const e = inst.exports; if (e.__wasm_call_ctors) e.__wasm_call_ctors(); }
  const e0 = insts[0].inst.exports;
  if (process.env.SHARED) { if (e0.__wasm_call_ctors) e0.__wasm_call_ctors(); if (e0.entry) e0.entry(); else { flush(); out.push('NO-ENTRY'); } }
  else if (e0._start) e0._start(); else { flush(); out.push('NO-START'); }
} catch (err) { flush(); out.push('ERR ' + String(err.message).replace(/\d+/g, 'N').slice(0, 100)); }
flush();
console.log(out.join('\n'));
"#;

const HDR: &str = "__attribute__((import_module(\"env\"), import_name(\"pl\"))) void pl(const char *);\n\
__attribute__((import_module(\"env\"), import_name(\"pr\"))) void pr(const char *, int);\n";

fn has(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A scratch directory, when clang, node and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "node"] {
        if !has(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("load.mjs"), LOADER).unwrap();
    Some(temp)
}

/// Compiles `source` (with the print imports prepended) for wasm32 at -O1 into `dir/name.o`; with `-x c++`
/// in `flags` the unit is C++17 with everything inside `extern "C"`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    let text =
        if flags.contains(&"c++") { format!("extern \"C\" {{\n{HDR}{source}}}\n") } else { format!("{HDR}{source}") };
    std::fs::write(&c, text).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32", "-O1", "-fno-builtin", "-fvisibility=default", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links with the reference wasm-ld or bald, then runs the output under node; returns the run output.
fn link_and_run(dir: &Path, reference: bool, options: &[&str], inputs: &[&Path], shared: bool) -> String {
    link_and_run_with(dir, reference, options, inputs, &[], shared)
}

/// As `link_and_run`, loading the wasm shared libraries `libs` after the output.
fn link_and_run_with(
    dir: &Path,
    reference: bool,
    options: &[&str],
    inputs: &[&Path],
    libs: &[&Path],
    shared: bool,
) -> String {
    let out = dir.join(if reference { "ref.wasm" } else { "bald.wasm" });
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let link = command.args(options.iter().map(OsStr::new)).args(inputs).arg("-o").arg(&out).output().unwrap();
    assert!(
        link.status.success(),
        "{} link failed: {}",
        if reference { "wasm-ld 23" } else { "bald" },
        String::from_utf8_lossy(&link.stderr)
    );
    let mut node = Command::new("node");
    node.arg(dir.join("load.mjs")).arg(&out).args(libs);
    if shared {
        node.env("SHARED", "1");
    }
    let run = node.output().unwrap();
    String::from_utf8_lossy(&run.stdout).trim().to_string()
}

const MAIN_S_T: &str = "extern int s[];\nextern int t(void);\nextern void __wasm_call_ctors(void);\n\
void _start(void) { __wasm_call_ctors(); pl(\"M\"); pr(\"s\", s[0]); pr(\"t\", t()); }\n";

/// Severity: wrong-output. Input: compiler-generated (round-45 wasm harness, space W3: two LTO units, a
/// C unit with the weak default `__attribute__((weak)) int t(void) { return 201; }` and a C++17 unit with
/// `extern "C" inline int t(void) { return 202; }` emitted for an address-taken use, the same with a weak
/// data array `s` and a C++17 `inline int s[1]`).
///
/// wasm-ld 23 (and 18) keeps the first definition when both are weak: the weak definition from the first
/// bitcode file prevails and the COMDAT (`linkonce_odr`) copy of the later file is discarded, exactly as in
/// the native link of the same objects (bald agrees there, and also when only one of the two units is
/// bitcode). With both units as bitcode bald marks the later COMDAT copy prevailing instead (resolution
/// `s,plx` on the second module, `s,x` on the first), so every caller gets the second unit's `t` and `s`:
/// the program prints `t=202 s=102` where wasm-ld's output prints `t=201 s=101`.
#[test]
fn wasm_lto_earlier_weak_definition_prevails_over_a_later_comdat_inline_definition() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(dir, "main", MAIN_S_T, &[]);
    let weak = compile(
        dir,
        "weak",
        "__attribute__((weak)) int s[1] = {101};\n__attribute__((weak)) int t(void) { return 201; }\n",
        &["-flto"],
    );
    let inline = compile(
        dir,
        "inline",
        "inline int s[1] = {102};\ninline __attribute__((noinline)) int t(void) { return 202; }\n\
         int (*volatile keep)(void) = t;\n__attribute__((constructor)) static void c2(void) { pl(\"C2\"); pr(\"s\", s[0]); }\n",
        &["-flto", "-x", "c++", "-std=c++17", "-fno-exceptions", "-fno-rtti"],
    );
    let inputs = [main.as_path(), weak.as_path(), inline.as_path()];
    let expected = link_and_run(dir, true, &[], &inputs, false);
    assert_eq!(expected, "C2 s=101\nM s=101 t=201", "wasm-ld 23 output changed");
    let actual = link_and_run(dir, false, &[], &inputs, false);
    assert_eq!(actual, expected, "bald lets the later bitcode COMDAT copy replace the earlier weak definition");
}

/// Severity: runtime. Input: compiler-generated (round-45 wasm harness, space W2: a `-fPIC` main calling
/// an undefined `extern int t(void);`, linked `-pie --experimental-pic --unresolved-symbols=ignore-all`).
///
/// wasm-ld 23 treats `--unresolved-symbols=ignore-all` the same way in PIC and non-PIC output: a call to an
/// undefined function goes to a synthesized trapping stub (`undefined_stub`), so the program traps
/// (`unreachable`) when it calls `t`; importing the function is what `--import-undefined` /
/// `--allow-undefined` / `import-dynamic` ask for. (LLD 18 imported it; bald follows wasm-ld 23.) bald
/// still binds the call to an `env.t` function import in PIE output, so the same program calls whatever
/// the embedder supplies (707 from the test loader) and carries on instead of trapping. Non-PIC output
/// agrees (both trap).
#[test]
fn wasm_pie_ignore_all_calls_a_trap_stub_for_an_undefined_function() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(
        dir,
        "main",
        "extern int t(void);\nextern void __wasm_call_ctors(void);\n\
         void _start(void) { __wasm_call_ctors(); pl(\"M\"); pr(\"t\", t()); }\n",
        &["-fPIC"],
    );
    let options = ["-pie", "--experimental-pic", "--unresolved-symbols=ignore-all"];
    let expected = link_and_run(dir, true, &options, &[main.as_path()], false);
    assert_eq!(expected, "M\nERR unreachable", "wasm-ld 23 output changed");
    let actual = link_and_run(dir, false, &options, &[main.as_path()], false);
    assert_eq!(actual, expected, "bald imports the undefined function instead of calling a trap stub");
}

/// Severity: runtime. Input: compiler-generated (round-45 wasm harness, space W3: a `-fPIC` PIE main
/// reading `extern int s[];`, a wasm shared library (linked `-shared` by wasm-ld 23) defining
/// `int s[1] = {101};`, then an `-flto` (or `-flto=thin`) unit with the weak default
/// `__attribute__((weak)) int s[1] = {102};` or a C++17 `inline int s[1]`).
///
/// wasm-ld 23 (as with a native object) does not let a later weak definition replace a symbol a shared
/// library already defines: the bitcode copy is non-prevailing (resolution `s,x`), the PIE imports
/// `GOT.mem.s`, and every unit reads the library's 101. bald agrees for a native weak object, but with
/// the bitcode unit it marks the weak copy prevailing (`s,px`), defines `s` in the PIE and drops the
/// import, so the main program and the bitcode unit read 102 while the library reads 101.
#[test]
fn wasm_lto_weak_definition_does_not_replace_an_earlier_shared_library_definition() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let lib_object = compile(
        dir,
        "lib",
        "int s[1] = {101};\n__attribute__((constructor)) static void c1(void) { pl(\"C1\"); pr(\"s\", s[0]); }\n",
        &["-fPIC"],
    );
    let lib = dir.join("liblib.so");
    let output = Command::new(reference_lld_path(Flavor::WasmLd))
        .args(["-shared", "--experimental-pic"])
        .arg(&lib_object)
        .arg("-o")
        .arg(&lib)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let main = compile(
        dir,
        "main",
        "extern int s[];\nextern void __wasm_call_ctors(void);\n\
         void _start(void) { __wasm_call_ctors(); pl(\"M\"); pr(\"s\", s[0]); }\n",
        &["-fPIC"],
    );
    let weak = compile(
        dir,
        "weak",
        "__attribute__((weak)) int s[1] = {102};\n\
         __attribute__((constructor)) static void c2(void) { pl(\"C2\"); pr(\"s\", s[0]); }\n",
        &["-fPIC", "-flto"],
    );
    let options = ["-pie", "--experimental-pic"];
    let inputs = [main.as_path(), lib.as_path(), weak.as_path()];
    let expected = link_and_run_with(dir, true, &options, &inputs, &[lib.as_path()], false);
    assert_eq!(expected, "C1 s=101\nC2 s=101\nM s=101", "wasm-ld 23 output changed");
    let actual = link_and_run_with(dir, false, &options, &inputs, &[lib.as_path()], false);
    assert_eq!(actual, expected, "bald lets the bitcode weak definition replace the shared library's");
}

/// Severity: wrong-output. Input: compiler-generated (round-45 wasm harness, space W3O: `--whole-archive`
/// around a link line that also holds an object between `--start-lib`/`--end-lib`, the pattern of
/// GN/Bazel-style link lines with an always-link library; the `--start-lib` object defines `t` and has
/// a constructor, nothing references `t` strongly).
///
/// wasm-ld 23 applies `--whole-archive` to archive files only: an object between `--start-lib` and
/// `--end-lib` stays lazy and is loaded only for a reference, so with just a weak reference to `t` the
/// member is not loaded (its constructor does not run and `t` is null). bald loads `--start-lib` objects
/// eagerly while `--whole-archive` is in effect, so the member's constructor runs and the weak reference
/// binds to its `t` (native and bitcode members alike).
#[test]
fn wasm_whole_archive_does_not_load_start_lib_objects() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(
        dir,
        "main",
        "extern int t(void) __attribute__((weak));\nextern void __wasm_call_ctors(void);\n\
         void _start(void) { __wasm_call_ctors(); pl(\"M\"); pr(\"t\", t ? t() : -1); }\n",
        &[],
    );
    let lazy = compile(
        dir,
        "lazy",
        "int t(void) { return 202; }\n__attribute__((constructor)) static void c2(void) { pl(\"C2\"); }\n",
        &[],
    );
    let inputs = [
        main.as_path(),
        Path::new("--whole-archive"),
        Path::new("--start-lib"),
        lazy.as_path(),
        Path::new("--end-lib"),
        Path::new("--no-whole-archive"),
    ];
    let expected = link_and_run(dir, true, &[], &inputs, false);
    assert_eq!(expected, "M t=-1", "wasm-ld 23 output changed");
    let actual = link_and_run(dir, false, &[], &inputs, false);
    assert_eq!(actual, expected, "bald loads the --start-lib object under --whole-archive");
}

/// Severity: rejection. Input: compiler-generated (round-45 wasm harness, space W3O: a native main calling
/// `extern int t(void);`, an `-flto` (or `-flto=thin`) unit defining `int t(void)`, then a native unit
/// declaring `__attribute__((import_module("m"), import_name("ti"))) extern int t(void);` and calling it).
///
/// wasm-ld 23 (and 18) checks import-module agreement only between undefined references of a symbol
/// that stays undefined; once the bitcode unit defines `t`, the later declaration with another import
/// module just binds to that definition and the link succeeds (every call reaches the definition, as
/// when the definition is a native object, where bald agrees). With the bitcode definition bald still
/// compares the two references' import modules and fails with "import module mismatch for symbol: t".
#[test]
fn wasm_bitcode_definition_satisfies_references_with_different_import_modules() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(
        dir,
        "main",
        "extern int t(void);\nextern void __wasm_call_ctors(void);\n\
         void _start(void) { __wasm_call_ctors(); pl(\"M\"); pr(\"t\", t()); }\n",
        &[],
    );
    let def = compile(dir, "def", "int t(void) { return 201; }\n", &["-flto"]);
    let user = compile(
        dir,
        "user",
        "__attribute__((import_module(\"m\"), import_name(\"ti\"))) extern int t(void);\n\
         __attribute__((constructor)) static void c2(void) { pl(\"C2\"); pr(\"t\", t()); }\n",
        &[],
    );
    let inputs = [main.as_path(), def.as_path(), user.as_path()];
    let expected = link_and_run(dir, true, &[], &inputs, false);
    assert_eq!(expected, "C2 t=201\nM t=201", "wasm-ld 23 output changed");
    let actual = link_and_run(dir, false, &[], &inputs, false);
    assert_eq!(actual, expected);
}
