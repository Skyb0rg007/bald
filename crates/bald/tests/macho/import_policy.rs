//! Cached edits preserve import policy, bindings, and section interpretation.
use bald_test_support_macho::image::{c_str, le32, load_commands};
use bald_test_support_macho::macho::{Md, assert_success, fixups_text, have_tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn stub(t: &Md, name: &str, exports: &str) -> PathBuf {
    let path = t.path(&format!("{name}.tbd"));
    std::fs::write(&path, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {exports} ]\n...\n", path.display())).unwrap();
    path
}

fn link(t: &Md, name: &str, inputs: &[&Path], extra: &[&str], cached: bool) -> (PathBuf, Output) {
    let dir = t.path(&format!("out-{name}-{cached}"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.dylib");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--incremental",
            "--no-fork",
            "--stats",
            "-arch",
            "arm64",
            "-dylib",
            "-install_name",
            "/test/client.dylib",
            "-platform_version",
            "macos",
            "13",
            "13",
        ])
        .args(extra)
        .args(inputs)
        .arg("-o")
        .arg(&path)
        .env(
            "BALD_CACHE",
            if cached {
                t.path(&format!("cache-{name}"))
            } else {
                PathBuf::from("0")
            },
        )
        .output()
        .unwrap();
    (path, output)
}

fn library_load(path: &Path, library: &Path) -> u32 {
    let bytes = std::fs::read(path).unwrap();
    load_commands(&bytes)
        .into_iter()
        .find(|command| {
            [0xc, 0x8000_0018].contains(&command.cmd)
                && c_str(
                    &bytes,
                    command.offset + le32(&bytes, command.offset + 8) as usize,
                ) == library.to_str().unwrap()
        })
        .unwrap()
        .cmd
}

#[test]
fn weak_definition_replacing_import_updates_unchanged_references() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = stub(&t, "value", "_value");
    let stable = t.cc_with(
        "stable.c",
        "extern int value; int stable(void){return value;}",
        &["-O1", "-g"],
    );
    for chained in [false, true] {
        let name = format!("shadow-{chained}");
        let extra = if chained {
            vec![]
        } else {
            vec!["-no_fixup_chains"]
        };
        let edited = t.cc_with(
            &format!("{name}.c"),
            "int other(void){return 1;}",
            &["-O1", "-g"],
        );
        let (_, result) = link(&t, &name, &[&stable, &edited, &library], &extra, true);
        assert_success(&result, "initial imported value");
        let unrelated = t.cc_with(&format!("{name}.c"), "__attribute__((weak,visibility(\"hidden\"))) int unrelated=9; int other(void){return 1;}", &["-O1","-g"]);
        let (_, result) = link(&t, &name, &[&stable, &unrelated, &library], &extra, true);
        assert_success(&result, "unrelated hidden weak definition");
        assert!(String::from_utf8_lossy(&result.stderr).contains("patch-link"));
        let edited = t.cc_with(
            &format!("{name}.c"),
            "__attribute__((weak,visibility(\"hidden\"))) int value=42; int other(void){return 1;}",
            &["-O1", "-g"],
        );
        let (cached, result) = link(&t, &name, &[&stable, &edited, &library], &extra, true);
        assert_success(&result, "weak definition replaces import");
        let (fresh, result) = link(&t, &name, &[&stable, &edited, &library], &extra, false);
        assert_success(&result, "fresh weak definition");
        assert!(!fixups_text(&fresh).contains("_value"));
        assert!(
            !fixups_text(&cached).contains("_value"),
            "unchanged code still binds the dylib: {}",
            fixups_text(&cached)
        );
    }
}

#[test]
fn new_weak_import_obeys_no_weak_imports() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = stub(&t, "provider", "_anchor, _value");
    for chained in [false, true] {
        let name = format!("no-weak-{chained}");
        let mut extra = vec!["-no_weak_imports"];
        if !chained {
            extra.push("-no_fixup_chains");
        }
        let source = t.cc_with(
            &format!("{name}.c"),
            "extern int anchor; int use(void){return anchor;}",
            &["-O1", "-g"],
        );
        assert_success(
            &link(&t, &name, &[&source, &library], &extra, true).1,
            "initial strong import",
        );
        let source = t.cc_with(&format!("{name}.c"), "extern int anchor; extern int value __attribute__((weak_import)); int use(void){return anchor+value;}", &["-O1","-g"]);
        let (_, cached) = link(&t, &name, &[&source, &library], &extra, true);
        let (_, fresh) = link(&t, &name, &[&source, &library], &extra, false);
        assert!(!fresh.status.success());
        assert!(
            !cached.status.success(),
            "cached link accepted forbidden weak import"
        );
        assert!(String::from_utf8_lossy(&cached.stderr).contains("-no_weak_imports"));
    }
}

#[test]
fn first_weak_use_of_unused_library_makes_it_optional() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let anchor = stub(&t, "anchor", "_anchor");
    let library = stub(&t, "unused", "_value, _other");
    for chained in [false, true] {
        for flat in [false, true] {
            let name = format!("optional-{chained}-{flat}");
            let mut extra = Vec::new();
            if !chained {
                extra.push("-no_fixup_chains");
            }
            if flat {
                extra.push("-flat_namespace");
            }
            let source = t.cc_with(
                &format!("{name}.c"),
                "extern int anchor; int use(void){return anchor;}",
                &["-O1", "-g"],
            );
            let (out, result) = link(&t, &name, &[&source, &anchor, &library], &extra, true);
            assert_success(&result, "initial unused library");
            assert_eq!(library_load(&out, &library), 0xc);
            let source = t.cc_with(&format!("{name}.c"),"extern int anchor; extern int value __attribute__((weak_import)); int use(void){return anchor+value;}",&["-O1","-g"]);
            let (out, result) = link(&t, &name, &[&source, &anchor, &library], &extra, true);
            assert_success(&result, "first optional import");
            let (fresh, fresh_result) =
                link(&t, &name, &[&source, &anchor, &library], &extra, false);
            assert_success(&fresh_result, "fresh optional import");
            assert_eq!(library_load(&fresh, &library), 0x8000_0018);
            assert_eq!(
                library_load(&out, &library),
                0x8000_0018,
                "cached library remained required"
            );
            assert!(String::from_utf8_lossy(&result.stderr).contains("patch-link"));
            let source = t.cc_with(&format!("{name}.c"),"extern int anchor,other; extern int value __attribute__((weak_import)); int use(void){return anchor+value+other;}",&["-O1","-g"]);
            let (out, result) = link(&t, &name, &[&source, &anchor, &library], &extra, true);
            assert_success(&result, "later required import");
            assert_eq!(
                library_load(&out, &library),
                0xc,
                "automatically optional library was mistaken for explicit weak-library option"
            );
            assert!(String::from_utf8_lossy(&result.stderr).contains("patch-link"));
        }
    }
}

fn custom_section(path: &Path) -> (u32, Vec<u8>) {
    let bytes = std::fs::read(path).unwrap();
    for command in load_commands(&bytes) {
        if command.cmd != 0x19 {
            continue;
        }
        for index in 0..le32(&bytes, command.offset + 64) as usize {
            let at = command.offset + 72 + index * 80;
            if c_str(&bytes, at) == "__custom" {
                let flags = le32(&bytes, at + 64);
                let offset = le32(&bytes, at + 48) as usize;
                return (
                    flags,
                    if flags & 0xff == 1 {
                        vec![0; 8]
                    } else {
                        bytes[offset..offset + 8].to_vec()
                    },
                );
            }
        }
    }
    panic!("no __custom section");
}

#[test]
fn changed_section_type_updates_contents_and_initializer_metadata() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = stub(&t, "section-anchor", "_anchor");
    let stable = t.cc_with(
        "section-stable.c",
        "extern int anchor; int stable(void){return anchor;}",
        &["-O1", "-g"],
    );
    for chained in [false, true] {
        for init in [false, true] {
            let name = format!("section-{chained}-{init}");
            let extra = if chained {
                vec![]
            } else {
                vec!["-no_fixup_chains"]
            };
            let code = ".section __TEXT,__text,regular,pure_instructions\n.globl _other\n_other: ret\n.subsections_via_symbols\n";
            let initial = if init {
                ".section __DATA,__custom,regular\n.p2align 3\n.globl _value\n_value: .quad _other\n"
            } else {
                ".zerofill __DATA,__custom,_value,8,3\n"
            };
            let source = t.cc(&format!("{name}.s"), &(code.to_owned() + initial));
            assert_success(
                &link(&t, &name, &[&stable, &source, &library], &extra, true).1,
                "initial section type",
            );
            let control = code.replace("_other: ret", "_other: nop\nret");
            let source = t.cc(&format!("{name}.s"), &(control + initial));
            let (_, result) = link(&t, &name, &[&stable, &source, &library], &extra, true);
            assert_success(&result, "same-type section edit");
            assert!(String::from_utf8_lossy(&result.stderr).contains("patch-link"));
            let edited = if init {
                ".section __DATA,__custom,mod_init_funcs\n.p2align 3\n.globl _value\n_value: .quad _other\n"
            } else {
                ".section __DATA,__custom,regular\n.p2align 3\n.globl _value\n_value: .quad 42\n"
            };
            let source = t.cc(&format!("{name}.s"), &(code.to_owned() + edited));
            let (cached, result) = link(&t, &name, &[&stable, &source, &library], &extra, true);
            assert_success(&result, "edited section type");
            let (fresh, result) = link(&t, &name, &[&stable, &source, &library], &extra, false);
            assert_success(&result, "fresh section type");
            assert_eq!(
                custom_section(&cached).0,
                custom_section(&fresh).0,
                "stale section type, {name}"
            );
            if !init {
                assert_eq!(
                    custom_section(&cached).1,
                    42u64.to_le_bytes(),
                    "initialized data was left zerofilled"
                );
            }
        }
    }
}

#[test]
fn no_weak_imports_accepts_a_strong_declaration_in_another_object() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = stub(&t, "mixed", "_anchor, _value");
    for chained in [false, true] {
        let name = format!("mixed-{chained}");
        let mut extra = vec!["-no_weak_imports"];
        if !chained {
            extra.push("-no_fixup_chains");
        }
        let first_name = format!("first-{name}.c");
        let second_name = format!("second-{name}.c");
        let first = t.cc_with(
            &first_name,
            "extern int anchor; int first(void){return anchor;}",
            &["-O1", "-g"],
        );
        let second = t.cc_with(
            &second_name,
            "extern int anchor; int second(void){return anchor;}",
            &["-O1", "-g"],
        );
        assert_success(
            &link(&t, &name, &[&first, &second, &library], &extra, true).1,
            "initial mixed declarations",
        );
        let first = t.cc_with(&first_name,"extern int anchor; extern int value __attribute__((weak_import)); int first(void){return anchor+value;}",&["-O1","-g"]);
        let second = t.cc_with(
            &second_name,
            "extern int anchor,value; int second(void){return anchor+value;}",
            &["-O1", "-g"],
        );
        let (_, result) = link(&t, &name, &[&first, &second, &library], &extra, true);
        assert_success(&result, "strong declaration wins with -no_weak_imports");
        assert!(String::from_utf8_lossy(&result.stderr).contains("patch-link"));
        assert_success(
            &link(&t, &name, &[&first, &second, &library], &extra, false).1,
            "fresh mixed declarations",
        );
    }
}
