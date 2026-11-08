#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, output_ok},
};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::{path::Path, process::Command};

fn compile(t: &TestDir, mode: &str, source: &str, name: &str) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args([
            "-O2",
            mode,
            "-c",
            &format!("{name}.c"),
            "-o",
            &format!("{name}.o"),
        ]),
        "compile fixture",
    );
}
fn vary(file: &Path, kind: &str) {
    let original = std::fs::read(file).unwrap();
    let mut changed = if kind.ends_with("missing") {
        bald_llvm_irsymtab::bitstream::without_symbol_tables(&original).unwrap().unwrap()
    } else {
        original
    };
    if kind == "stale" {
        let tables = bald_llvm_irsymtab::bitstream::extract(&changed).unwrap();
        let offset = tables.symbols.as_ptr() as usize - changed.as_ptr() as usize;
        changed[offset + 8..offset + 12].fill(0); // Force LLVM's producer upgrade.
    }
    if kind.starts_with("wrapped") {
        let mut wrapped: Vec<u8> =
            [0x0b17c0deu32, 0, 20, changed.len() as u32, 0].into_iter().flat_map(u32::to_le_bytes).collect();
        wrapped.extend(changed);
        changed = wrapped;
    }
    std::fs::write(file, changed).unwrap();
}
fn link(t: &TestDir, linker: &Path, tag: &str, files: &[&str], options: &[&str]) -> String {
    output_ok(
        Command::new("clang")
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .arg(format!("--ld-path={}", linker.display()))
            .args(files)
            .args(options)
            .args(["-o", tag]),
        "link fixture",
    );
    String::from_utf8(output_ok(&mut Command::new(t.path(tag)), "run fixture").stdout).unwrap()
}
fn bald(t: &TestDir, name: &str) -> std::path::PathBuf {
    let path = t.path(name);
    std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
    path
}
const DEAD: &str = "#include <stdio.h>\n__attribute__((section(\"ds_a\"))) int g=7;\n__attribute__((noinline,section(\"handlers\"))) int live(int x){return x+1;}\n__attribute__((noinline,section(\"handlers\"))) int dead(void){return g;}\nextern char __start_ds_a[] __attribute__((weak)),__stop_ds_a[] __attribute__((weak));\nint main(int c,char**v){printf(\"%ld %d\\n\",(long)(__stop_ds_a-__start_ds_a),live(c));return 0;}\n";
const ENTRY: &str = "__attribute__((section(\"entries\"))) int entry=7;\n";
const READER: &str = "#include <stdio.h>\nextern int __start_entries[],__stop_entries[];\nint main(void){printf(\"%ld %d\\n\",(long)(__stop_entries-__start_entries),__start_entries[0]);return 0;}\n";

#[test]
fn full_and_thin_lto_drop_unreferenced_sections_with_rebuilt_tables() {
    for mode in ["-flto", "-flto=thin"] {
        for kind in ["ordinary", "missing", "stale", "wrapped-missing"] {
            let t = TestDir::new();
            compile(&t, mode, DEAD, "dead");
            vary(&t.path("dead.o"), kind);
            let input = std::fs::read(t.path("dead.o")).unwrap();
            let expected =
                link(&t, &reference_lld_path(Flavor::LdLld), "ref", &["dead.o"], &["-flto", "-Wl,--gc-sections"]);
            assert_eq!(expected, "0 2\n", "{mode} {kind}");
            let actual = link(&t, &bald(&t, "ld.lld"), "out", &["dead.o"], &["-flto", "-Wl,--gc-sections"]);
            assert_eq!(actual, expected, "{mode} {kind}");
            assert_eq!(std::fs::read(t.path("dead.o")).unwrap(), input, "inputs remain unchanged");
        }
    }
}

#[test]
fn native_and_ir_markers_preserve_named_section_and_original_input() {
    for mode in ["-flto", "-flto=thin"] {
        for reader_mode in ["-fno-lto", mode] {
            for kind in ["ordinary", "missing", "stale", "wrapped-missing"] {
                let t = TestDir::new();
                compile(&t, mode, ENTRY, "entry");
                compile(&t, reader_mode, READER, "reader");
                vary(&t.path("entry.o"), kind);
                let expected = link(
                    &t,
                    &reference_lld_path(Flavor::LdLld),
                    "ref",
                    &["entry.o", "reader.o"],
                    &["-flto", "-Wl,--gc-sections,-z,nostart-stop-gc"],
                );
                assert_eq!(expected, "1 7\n");
                let actual = link(
                    &t,
                    &bald(&t, "ld.lld"),
                    "out",
                    &["entry.o", "reader.o"],
                    &["-flto", "-Wl,--gc-sections,-z,nostart-stop-gc"],
                );
                assert_eq!(actual, expected, "{mode} {reader_mode} {kind}");
                let sections = output_ok(Command::new("readelf").args(["-SW"]).arg(t.path("out")), "read sections");
                assert!(String::from_utf8_lossy(&sections.stdout).contains(" entries "));
            }
        }
    }
}

#[test]
fn index_and_saved_temporary_routes_apply_the_same_policy() {
    let t = TestDir::new();
    compile(&t, "-flto=thin", DEAD, "dead");
    vary(&t.path("dead.o"), "missing");
    let options = ["-flto=thin", "-Wl,--gc-sections,--save-temps,--thinlto-emit-index-files"];
    let expected = link(&t, &reference_lld_path(Flavor::LdLld), "ref", &["dead.o"], &options);
    let actual = link(&t, &bald(&t, "ld.lld"), "out", &["dead.o"], &options);
    assert_eq!(actual, expected);
    assert_eq!(actual, "0 2\n");
}

#[test]
fn gnu_plugin_retention_is_unchanged() {
    for mode in ["-flto", "-flto=thin"] {
        let t = TestDir::new();
        compile(&t, mode, DEAD, "dead");
        let options = [mode, "-Wl,--gc-sections"];
        let expected = link(&t, Path::new("/usr/bin/ld"), "ref", &["dead.o"], &options);
        let actual = link(&t, &bald(&t, "ld"), "out", &["dead.o"], &options);
        assert_eq!(actual, expected);
        assert_eq!(actual, "4 2\n");
    }
}

#[test]
fn compiler_used_assembly_targets_survive_without_encapsulation_markers() {
    let source = "__attribute__((used,noinline,section(\"handlers\"))) int asm_target(void){return 42;}\nint main(void){int r;__asm__ volatile(\"call asm_target\":\"=a\"(r)::\"memory\",\"cc\");return r!=42;}\n";
    for mode in ["-flto", "-flto=thin"] {
        let t = TestDir::new();
        compile(&t, mode, source, "asm");
        vary(&t.path("asm.o"), "missing");
        let options = [mode, "-Wl,--gc-sections"];
        let expected = link(&t, &reference_lld_path(Flavor::LdLld), "ref", &["asm.o"], &options);
        assert_eq!(link(&t, &bald(&t, "ld.lld"), "out", &["asm.o"], &options), expected);
    }
}

#[test]
fn rebuilt_metadata_keeps_non_utf8_input_names() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let t = TestDir::new();
    compile(&t, "-flto=thin", DEAD, "dead");
    vary(&t.path("dead.o"), "missing");
    let object = t.dir.path().join(OsString::from_vec(b"module-\xff.o".to_vec()));
    std::fs::rename(t.path("dead.o"), &object).unwrap();
    for (linker, tag) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald(&t, "ld.lld"), "out")] {
        output_ok(
            Command::new("clang")
                .current_dir(t.dir.path())
                .env("BALD_CACHE", "0")
                .arg(format!("--ld-path={}", linker.display()))
                .arg(&object)
                .args(["-flto=thin", "-Wl,--gc-sections", "-o", tag]),
            "link non-UTF-8 input",
        );
        assert_eq!(
            String::from_utf8(output_ok(&mut Command::new(t.path(tag)), "run non-UTF-8 fixture").stdout).unwrap(),
            "0 2\n"
        );
    }
}
