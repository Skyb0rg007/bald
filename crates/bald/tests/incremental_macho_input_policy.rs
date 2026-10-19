//! Changed inputs obey the full link's visibility, metadata and option policy.
#![cfg(unix)]
use bald_test_support_incremental::{cache, checked, compile_asm, fixture, link};
use bald_test_support_macho::image::{c_str, le32, load_commands, read_at_vmaddr, symbol_table};
use std::path::Path;
use std::process::Command;

const ARGS: &[&str] = &[
    "--no-fork",
    "--threads=1",
    "--stats",
    "--incremental",
    "-dylib",
    "-arch",
    "arm64",
    "-platform_version",
    "macos",
    "11",
    "11",
    "-install_name",
    "/policy",
    "edit.o",
    "fill.o",
];
fn object(dir: &Path, name: &str, source: &str) {
    compile_asm(dir, "arm64-apple-macos11", name, source);
}
fn setup(dir: &Path) {
    object(
        dir,
        "fill",
        ".data\n.globl _padding\n_padding:.space 16384\n",
    );
}
fn image(dir: &Path, fresh: bool) -> Vec<u8> {
    std::fs::read(dir.join(if fresh { "scratch/out" } else { "out" })).unwrap()
}
fn metadata(image: &[u8], name: &str) -> (u32, u32) {
    for cmd in load_commands(image).into_iter().filter(|c| c.cmd == 0x19) {
        for i in 0..le32(image, cmd.offset + 64) as usize {
            let at = cmd.offset + 72 + 80 * i;
            if image[at..at + 16].split(|&b| b == 0).next().unwrap() == name.as_bytes() {
                return (le32(image, at + 64), le32(image, at + 52));
            }
        }
    }
    panic!("missing section {name}");
}
fn code(image: &[u8], name: &str, len: usize) -> Vec<u8> {
    let address = symbol_table(image)
        .iter()
        .find(|s| s.name == name)
        .unwrap()
        .n_value;
    read_at_vmaddr(image, address, len).unwrap()
}

#[test]
fn changed_section_attributes_match_fresh_link() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    for (step, attr) in [
        "regular,pure_instructions",
        "regular",
        "regular,pure_instructions",
    ]
    .iter()
    .enumerate()
    {
        object(
            dir,
            "edit",
            &format!(
                ".section __TEXT,__custom,{attr}\n.globl _foo\n_foo:mov w0,#7;ret\n.subsections_via_symbols\n"
            ),
        );
        let log = link(dir, ARGS, false);
        if step != 0 {
            assert!(!log.contains("patch-link:"), "{log}");
        }
        link(dir, ARGS, true);
        assert_eq!(
            metadata(&image(dir, false), "__custom"),
            metadata(&image(dir, true), "__custom")
        );
        assert!(link(dir, ARGS, false).contains("null-link:"));
    }
}

#[test]
fn increased_section_alignment_matches_fresh_link() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    for align in [2, 3, 8] {
        object(
            dir,
            "edit",
            &format!(
                ".section __TEXT,__custom,regular,pure_instructions\n.p2align {align}\n.globl _foo\n_foo:mov w0,#7;ret\n.subsections_via_symbols\n"
            ),
        );
        let log = link(dir, ARGS, false);
        if align == 3 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(dir, ARGS, true);
        assert_eq!(
            metadata(&image(dir, false), "__custom"),
            metadata(&image(dir, true), "__custom")
        );
        assert!(link(dir, ARGS, false).contains("null-link:"));
    }
}

#[test]
fn ignored_optimization_hints_stay_ignored_in_patches() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    let mut args = ARGS.to_vec();
    args.push("-ignore_optimization_hints");
    for value in [7, 8, 9] {
        object(
            dir,
            "edit",
            &format!(
                ".text\n.globl _foo\n_foo:\nL0:adrp x0,_padding@PAGE\nL1:add x0,x0,_padding@PAGEOFF\nmov w1,#{value}\nret\n.loh AdrpAdd L0,L1\n.subsections_via_symbols\n"
            ),
        );
        let log = link(dir, &args, false);
        if value != 7 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(dir, &args, true);
        assert_eq!(
            code(&image(dir, false), "_foo", 16),
            code(&image(dir, true), "_foo", 16)
        );
    }
}

#[test]
fn hidden_archive_definitions_stay_private_in_patches() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    object(
        dir,
        "edit",
        ".text\n.globl _foo\n_foo:b _hidden\n.subsections_via_symbols\n",
    );
    let mut args = ARGS.to_vec();
    args.extend(["-L.", "-hidden-lhidden"]);
    for value in [7, 8, 9] {
        object(
            dir,
            "hidden",
            &format!(
                ".text\n.globl _hidden\n_hidden:mov w0,#{value};ret\n.subsections_via_symbols\n"
            ),
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "libhidden.a", "hidden.o"]),
        );
        let log = link(dir, &args, false);
        if value != 7 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(dir, &args, true);
        for fresh in [false, true] {
            let symbols = symbol_table(&image(dir, fresh));
            let hidden = symbols.iter().find(|s| s.name == "_hidden").unwrap();
            assert_eq!(hidden.n_type & 1, 0, "private definition became external");
            let output = Command::new("llvm-objdump")
                .current_dir(dir)
                .args([
                    "--macho",
                    "--exports-trie",
                    if fresh { "scratch/out" } else { "out" },
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("_hidden"));
        }
    }
}

#[test]
fn no_inits_checks_even_non_emitted_sections() {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    object(
        dir,
        "edit",
        ".text\n.globl _foo\n_foo:ret\n.subsections_via_symbols\n",
    );
    let mut args = ARGS.to_vec();
    args.push("-no_inits");
    link(dir, &args, false);
    object(
        dir,
        "edit",
        ".text\n.globl _foo\n_foo:ret\n.section __LLVM,__init,mod_init_funcs\n.quad _foo\n.subsections_via_symbols\n",
    );
    for fresh in [false, true] {
        let result = Command::new(bald_test_support_base::bald_executable())
            .current_dir(dir)
            .args(&args)
            .args(["-o", if fresh { "scratch/out" } else { "out" }])
            .env("BALD_CACHE", cache(dir, fresh))
            .output()
            .unwrap();
        assert!(
            !result.status.success(),
            "accepted a static initializer with -no_inits"
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("static initializer found"));
    }
}

#[test]
fn absolute_zero_does_not_pull_its_unchanged_provider() {
    let temp = fixture();
    let dir = temp.path();
    // Large enough that erroneously pulling the provider forces a full link.
    object(
        dir,
        "fill",
        ".data\n.globl _padding\n_padding:.space 17825792\n.globl _zero\n_zero=0\n",
    );
    for value in [7, 8, 9] {
        object(
            dir,
            "edit",
            &format!(
                ".text\n.globl _foo\n_foo:mov w0,#{value};ret\n.data\n.globl _ptr\n_ptr:.quad _zero\n.subsections_via_symbols\n"
            ),
        );
        let log = link(dir, ARGS, false);
        if value != 7 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(dir, ARGS, true);
        assert_eq!(code(&image(dir, false), "_ptr", 8), vec![0; 8]);
        assert_eq!(
            code(&image(dir, false), "_foo", 8),
            code(&image(dir, true), "_foo", 8)
        );
    }
}

fn stub(install: &str, symbols: &str) -> String {
    format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{install}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {symbols} ]\n"
    )
}

#[test]
fn new_imports_find_the_recorded_dylib_source() {
    new_imports(false);
}
#[test]
fn public_reexports_respect_no_implicit_dylibs() {
    new_imports(true);
}
fn new_imports(inlined: bool) {
    let temp = fixture();
    let dir = temp.path();
    setup(dir);
    let mut text;
    let mut args = ARGS.to_vec();
    args.push("wrapper.tbd");
    if inlined {
        args.push("-no_implicit_dylibs");
        // The parent's install name is itself a readable source in this case.
        text = stub(dir.join("wrapper.tbd").to_str().unwrap(), "_anchor");
        text += "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ /usr/lib/libIncrementalPublic.dylib ]\n";
        text += &stub("/usr/lib/libIncrementalPublic.dylib", "_value");
    } else {
        text = stub("/nonexistent/libIncremental.dylib", "_anchor, _value");
    }
    std::fs::write(dir.join("wrapper.tbd"), text + "...\n").unwrap();
    for symbol in ["_anchor", "_value"] {
        object(
            dir,
            "edit",
            &format!(
                ".text\n.globl _foo\n_foo:b {symbol}\n.data\n.globl _keep\n_keep:.quad _anchor\n.subsections_via_symbols\n"
            ),
        );
        let log = link(dir, &args, false);
        if symbol == "_value" {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(dir, &args, true);
        for fresh in [false, true] {
            let symbols = symbol_table(&image(dir, fresh));
            let imported = symbols
                .iter()
                .find(|s| s.name == symbol && s.n_type & 0xe == 0)
                .unwrap();
            let bytes = image(dir, fresh);
            let sym = load_commands(&bytes)
                .into_iter()
                .find(|c| c.cmd == 2)
                .unwrap();
            let offset = le32(&bytes, sym.offset + 8) as usize;
            let count = le32(&bytes, sym.offset + 12) as usize;
            let strings = le32(&bytes, sym.offset + 16) as usize;
            let at = (0..count)
                .map(|i| offset + i * 16)
                .find(|&at| c_str(&bytes, strings + le32(&bytes, at) as usize) == imported.name)
                .unwrap();
            assert_eq!(
                u16::from_le_bytes(bytes[at + 6..at + 8].try_into().unwrap()) >> 8,
                1
            );
        }
        assert!(link(dir, &args, false).contains("null-link:"));
    }
}
