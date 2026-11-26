//! wasm64 indirect calls through table64 next to objects that retain the
//! legacy table32 import: LLVM 19 moved wasm64 `call_indirect` to table64,
//! and these fixtures mix that ABI with table32 producers.

use bald_test_support_wasm_objects::{Linker, Scratch, execute, node_runs_wasm64, read_u};
use std::path::{Path, PathBuf};
use std::process::Command;

const DATA: &str = "int h(int); int (*hp)(int)=h;";
const CODE: &str = "int h(int x){return x+40;} extern int (*hp)(int); int run(int x){return hp(x);}";

/// A clang of major version 19 or later.
fn clang19() -> Option<String> {
    let found =
        ["clang".to_owned()].into_iter().chain((19..=30).rev().map(|major| format!("clang-{major}"))).find(|c| {
            Command::new(c).arg("--version").output().is_ok_and(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                let major = text.split("clang version ").nth(1).and_then(|v| v.split('.').next()?.parse::<u32>().ok());
                major.is_some_and(|major| major >= 19)
            })
        });
    if found.is_none() {
        eprintln!("skipping: mixed wasm64 table32/table64 fixtures need Clang 19 or newer");
    }
    found
}

fn clang(compiler: &str, args: &[&Path], flags: &[&str]) {
    let out = Command::new(compiler).arg("--target=wasm64").args(flags).args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn compile(t: &Scratch, compiler: &str, name: &str, text: &str) -> PathBuf {
    let source = t.path(&format!("{name}.c"));
    std::fs::write(&source, text).unwrap();
    let object = source.with_extension("o");
    clang(compiler, &[&source, Path::new("-o"), &object], &["-O2", "-c"]);
    object
}

/// Clears the table64 limit flag of each table import of `object`.
fn retain_table32(object: &Path) {
    let mut data = std::fs::read(object).unwrap();
    let mut at = 8;
    let mut flags = Vec::new();
    while at < data.len() {
        let kind = data[at];
        let (size, start) = read_u(&data, at + 1);
        at = start + size as usize;
        if kind != 2 {
            continue;
        }
        let (count, mut pos) = read_u(&data, start);
        for _ in 0..count {
            for _ in 0..2 {
                let (size, next) = read_u(&data, pos);
                pos = next + size as usize;
            }
            let kind = data[pos];
            pos += 1;
            match kind {
                0 => pos = read_u(&data, pos).1,
                1 | 2 => {
                    if kind == 1 {
                        assert_eq!(data[pos], 0x70);
                        pos += 1;
                    }
                    let (limits, next) = read_u(&data, pos);
                    if kind == 1 {
                        flags.push(pos);
                    }
                    pos = read_u(&data, next).1;
                    if limits & 1 != 0 {
                        pos = read_u(&data, pos).1;
                    }
                }
                3 => pos += 2,
                4 => pos = read_u(&data, read_u(&data, pos).1).1,
                other => panic!("import kind {other}"),
            }
        }
    }
    for at in flags {
        data[at] &= !4;
    }
    std::fs::write(object, data).unwrap();
}

/// `u.c` compiled to a table32 caller: `run`/`hp` renamed `oldrun`/`oldhp`,
/// its call index wrapped to i32 and its copy of `h` removed so it shares
/// the modern object's definition.
fn legacy(t: &Scratch, compiler: &str) -> PathBuf {
    let assembly = t.path("legacy.s");
    clang(compiler, &[&t.path("u.c"), Path::new("-o"), &assembly], &["-O2", "-S"]);
    let text = std::fs::read_to_string(&assembly).unwrap();
    let text = text.replace("\tcall_indirect", "\ti32.wrap_i64\n\tcall_indirect").replace("run", "oldrun");
    let text = text.replace("hp", "oldhp");
    let begin = text.find("\t.section\t.text.h").unwrap();
    let finish = begin + text[begin..].find("\t.section\t.text.oldrun").unwrap();
    std::fs::write(&assembly, [&text[..begin], &text[finish..]].concat()).unwrap();
    let object = assembly.with_extension("o");
    clang(compiler, &[&assembly, Path::new("-o"), &object], &["-c"]);
    retain_table32(&object);
    object
}

fn runs(image: &Path, export: &str) {
    assert_eq!(execute(image, &format!("e.{export}(2)"), "{}"), 42, "{}: wrong indirect call", image.display());
}

fn link(t: &Scratch, linker: Linker, objects: &[PathBuf], flags: &[&str], output: &str) -> PathBuf {
    t.link_with(linker, objects, &[&["-mwasm64"], flags].concat(), output)
}

fn modern(t: &Scratch, compiler: &str) -> (PathBuf, PathBuf) {
    let data = compile(t, compiler, "d", DATA);
    retain_table32(&data);
    (data, compile(t, compiler, "u", CODE))
}

#[test]
fn table64_code_links_with_table32_data_in_both_orders() {
    let Some(compiler) = clang19() else { return };
    if !node_runs_wasm64() {
        return;
    }
    let Some(t) = Scratch::new(&[], true) else { return };
    let (data, code) = modern(&t, &compiler);
    for order in [[&data, &code], [&code, &data]] {
        let order = order.map(PathBuf::clone);
        for linker in [Linker::Lld, Linker::Bald] {
            runs(&link(&t, linker, &order, &["--export=run"], "out.wasm"), "run");
        }
    }
}

#[test]
fn partial_links_of_mixed_table_widths_keep_the_table64_abi() {
    let Some(compiler) = clang19() else { return };
    if !node_runs_wasm64() {
        return;
    }
    let Some(t) = Scratch::new(&[], true) else { return };
    let (data, code) = modern(&t, &compiler);
    for order in [[&data, &code], [&code, &data]] {
        let order = order.map(PathBuf::clone);
        for linker in [Linker::Lld, Linker::Bald] {
            let partial = link(&t, linker, &order, &["-r"], "partial.o");
            runs(&link(&t, linker, &[partial], &["--export=run"], "out.wasm"), "run");
        }
    }
}

/// Current wasm-ld defaults legacy memory64 code to table64, so Node alone
/// judges the retained table32 caller.
#[test]
fn legacy_table32_callers_run_and_only_live_ones_conflict_with_table64() {
    let Some(compiler) = clang19() else { return };
    if !node_runs_wasm64() {
        return;
    }
    let Some(t) = Scratch::new(&[], false) else { return };
    let data = compile(&t, &compiler, "d", "int h(int); int (*hp)(int)=h; int (*oldhp)(int)=h;");
    let code = compile(&t, &compiler, "u", CODE);
    let legacy = legacy(&t, &compiler);
    let h = compile(&t, &compiler, "h", "int h(int x){return x+40;}");
    let objects = [data.clone(), legacy.clone(), h];
    runs(&link(&t, Linker::Bald, &objects, &["--export=oldrun"], "out.wasm"), "oldrun");
    let objects = [data, code, legacy];
    runs(&link(&t, Linker::Bald, &objects, &["--export=run"], "out.wasm"), "run");
    let flags = ["-mwasm64", "--export=run", "--export=oldrun"];
    let result = t.try_link(Linker::Bald, &objects, &flags, "out.wasm");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("table width mismatch"));
}
