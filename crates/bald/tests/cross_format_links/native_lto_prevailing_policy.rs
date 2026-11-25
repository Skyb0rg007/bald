#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use bald_test_support_pe::pe::{P, contains_bytes, has, run};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

#[test]
fn ld64_lto_weak_ir_definition_prevails_over_a_native_common() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = t.path("libSystem.tbd");
    std::fs::write(
        &system,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    let legacy = "int counter;\nint get_legacy(void) { return counter; }\n";
    let library = "__attribute__((weak)) int counter = 0x5eed1234;\nint get_library(void) { return counter; }\n";
    let main = "int get_legacy(void); int get_library(void);\n\
                int main(void) { return get_legacy() + get_library(); }\n";
    let marker = 0x5eed_1234u32.to_le_bytes();
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let main = t.compile(&target, &format!("main-{arch}.c"), main, &["-O1"]);
        let legacy = t.compile(&target, &format!("legacy-{arch}.c"), legacy, &["-O1", "-fcommon"]);
        for mode in ["-flto", "-flto=thin"] {
            let label = format!("{arch}{}", mode.replace('=', "-"));
            let ir = t.compile(&target, &format!("library{label}.c"), library, &["-O1", mode]);
            for (order, inputs) in [("legacy-ir", [&legacy, &ir]), ("ir-legacy", [&ir, &legacy])] {
                let mut holds = Vec::new();
                for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                    let out = t.path(&format!("{label}-{order}.{who}"));
                    let output = Command::new(linker)
                        .env("BALD_CACHE", "0")
                        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-o"])
                        .arg(&out)
                        .arg(&main)
                        .args(inputs)
                        .arg(&system)
                        .output()
                        .unwrap();
                    assert_success(&output, &format!("{who} {label} {order}"));
                    holds.push(contains_bytes(&std::fs::read(&out).unwrap(), &marker));
                }
                assert!(holds[0], "ld64.lld 23 {label} {order} no longer keeps the weak definition's value");
                if !holds[1] {
                    wrong.push(format!("{label} {order}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "bald lets a native common displace the bitcode weak definition (counter is zero-filled):\n{}",
        wrong.join("\n")
    );
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    if !has("clang") {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles C `source` for wasm32 at -O1 (plus `flags`) into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(reference: bool, options: &[&str], inputs: &[&Path], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(options.iter().map(OsStr::new)).args(inputs).arg("-o").arg(out).output().unwrap()
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// Export names in export-section order.
fn exports(module: &[u8]) -> Vec<String> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        if id == 7 {
            let payload = &module[at..at + size];
            let mut p = 0;
            let mut names = Vec::new();
            for _ in 0..leb(payload, &mut p) {
                let len = leb(payload, &mut p) as usize;
                names.push(String::from_utf8_lossy(&payload[p..p + len]).into_owned());
                p += len + 1;
                leb(payload, &mut p);
            }
            return names;
        }
        at += size;
    }
    Vec::new()
}

/// wasm-ld 23 defines `__start_<sec>`/`__stop_<sec>` only for live output
/// segments; when the only `em_asm` segment is garbage collected, an explicit
/// `--export=__start_em_asm` is an ordinary error ("symbol exported via
/// --export not found: __start_em_asm").
#[test]
fn wasm_explicit_export_of_a_collected_section_bound_is_an_error_not_a_panic() {
    let Some(temp) = wasm_setup() else { return };
    let dir = temp.path();
    let main = wasm_compile(dir, "main", "int go(void) { return 1; }\n", &[]);
    let em = wasm_compile(
        dir,
        "em",
        "__attribute__((section(\"em_asm\"), aligned(1)))\n\
         static const char code0[] = \"{ console.log('hi'); }\";\n\
         int maybe_used(void) { return (int)(__SIZE_TYPE__)code0; }\n",
        &[],
    );
    let options = ["--no-entry", "--export=go", "--export=__start_em_asm"];
    let reference = wasm_link(true, &options, &[&main, &em], &dir.join("ref.wasm"));
    assert!(!reference.status.success(), "wasm-ld 23 now accepts the export");
    let ours = wasm_link(false, &options, &[&main, &em], &dir.join("bald.wasm"));
    let stderr = String::from_utf8_lossy(&ours.stderr);
    assert!(
        ours.status.code() == Some(1) && !stderr.contains("panicked"),
        "bald should reject the export as wasm-ld 23 does ({:?}): {stderr}",
        ours.status
    );
}

/// wasm-ld 23 makes `__wasm_init_memory_flag` while laying out memory, before
/// `addStartStopSymbols` makes the section bounds, so `--export-all` exports
/// `..., __wasm_first_page_end, __wasm_init_memory_flag, __start_zz_sec,
/// __stop_zz_sec, __start_aa_sec, __stop_aa_sec, __wasm_init_memory`.
#[test]
fn wasm_shared_memory_init_flag_export_precedes_section_bounds() {
    let Some(temp) = wasm_setup() else { return };
    let dir = temp.path();
    let object = wasm_compile(
        dir,
        "sections",
        "__attribute__((section(\"zz_sec\"), used)) int z1 = 1;\n\
         __attribute__((section(\"aa_sec\"), used)) int a1 = 3;\n\
         int go(void) { return z1 + a1; }\n",
        &["-matomics", "-mbulk-memory"],
    );
    let options = ["--no-entry", "--export-all", "--shared-memory", "--max-memory=131072"];
    let mut modules = Vec::new();
    for (reference, name) in [(true, "ref.wasm"), (false, "bald.wasm")] {
        let out = dir.join(name);
        let output = wasm_link(reference, &options, &[&object], &out);
        assert!(output.status.success(), "{name}: {}", String::from_utf8_lossy(&output.stderr));
        let names = exports(&std::fs::read(&out).unwrap());
        modules.push(
            names
                .into_iter()
                .filter(|name| {
                    name.starts_with("__start_") || name.starts_with("__stop_") || name == "__wasm_init_memory_flag"
                })
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(
        modules[0],
        ["__wasm_init_memory_flag", "__start_zz_sec", "__stop_zz_sec", "__start_aa_sec", "__stop_aa_sec"]
    );
    assert_eq!(modules[1], modules[0], "export order of the init flag and the section bounds");
}

fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compiles C `source` (written to `name`) with clang for `target`.
fn cc_pe(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// MinGW `ld.lld -u zlib_plugin` reaches the COFF driver as
/// `-includeoptional:zlib_plugin` (lld-link's own `/includeoptional:` the
/// same): the name is lazy after all inputs are read, so LLD 23 (and 18) loads
/// the member and adds `zlib_plugin` as a GC root, which LTO preserves; the
/// program finds one plugin.
#[test]
fn lld_optional_include_satisfied_by_a_bitcode_member_keeps_its_definition() {
    if !has("clang") || !has("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let t = P::new();
    let mut wrong = Vec::new();
    for target in ["x86_64-w64-mingw32", "x86_64-pc-windows-msvc"] {
        let msvc = target.ends_with("msvc");
        let reference = reference_lld_path(if msvc { Flavor::LldLink } else { Flavor::LdLld });
        if !reference.is_file() {
            eprintln!("skipping: no reference LLD");
            return;
        }
        let registry = cc_pe(
            &t,
            target,
            &format!("reg-{target}.c"),
            "struct plugin { const char *name; };\n\
             __attribute__((section(\".plug$a\"))) const struct plugin plug_begin = { 0 };\n\
             __attribute__((section(\".plug$z\"))) const struct plugin plug_end = { 0 };\n\
             int mainCRTStartup(void) {\n\
               int n = 0;\n\
               for (const struct plugin *p = &plug_begin + 1; p < &plug_end; p++) n += p->name != 0;\n\
               return n;\n\
             }\n",
            &[],
        );
        for mode in ["-flto", "-flto=thin"] {
            let label = format!("{target}{}", mode.replace('=', "-"));
            let member = cc_pe(
                &t,
                target,
                &format!("zp{label}.c"),
                "struct plugin { const char *name; };\n\
                 __attribute__((section(\".plug$m\"))) const struct plugin zlib_plugin = { \"zlib-plugin-entry\" };\n",
                &[mode],
            );
            let library = t.path(&format!("libzp{label}.a"));
            let _ = std::fs::remove_file(&library);
            run(Command::new("llvm-ar").arg("rcs").arg(&library).arg(&member));
            let mut kept = Vec::new();
            for (who, linker) in
                [("lld", reference.clone()), ("bald", bald_as(&t, if msvc { "lld-link" } else { "ld.lld" }))]
            {
                let image = t.path(&format!("{label}-{who}.exe"));
                let mut command = Command::new(linker);
                command.env("BALD_CACHE", "0");
                if msvc {
                    command
                        .args([
                            "/entry:mainCRTStartup",
                            "/subsystem:console",
                            "/nodefaultlib",
                            "/includeoptional:zlib_plugin",
                        ])
                        .arg(format!("/out:{}", image.display()));
                } else {
                    command.args(["-m", "i386pep", "--entry=mainCRTStartup", "-u", "zlib_plugin", "-o"]).arg(&image);
                }
                let out = command.arg(&registry).arg(&library).output().unwrap();
                assert!(out.status.success(), "{who} {label}: {}", String::from_utf8_lossy(&out.stderr));
                kept.push(contains_bytes(&std::fs::read(&image).unwrap(), b"zlib-plugin-entry"));
            }
            assert!(kept[0], "LLD 23 {label} no longer keeps the optional include's definition");
            if !kept[1] {
                wrong.push(label);
            }
        }
    }
    assert!(wrong.is_empty(), "bald drops the definition the optional include loaded:\n{}", wrong.join("\n"));
}
