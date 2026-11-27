#![cfg(target_os = "linux")]
//! lld-link driver policies compared with the reference lld-link: librarian
//! mode, GNU-style options, `/nodefaultlib` spellings, undersized load
//! configurations, PDB global data records and the default timestamp.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use std::process::Command;

const ENTRY: &str = ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n";
const CONSOLE: [&str; 2] = ["/subsystem:console", "/entry:mainCRTStartup"];

fn setup(tools: &[&str]) -> Option<AsmLinks> {
    AsmLinks::ready(&[&["clang"], tools].concat(), false)
}

fn pe_object(t: &AsmLinks, name: &str, source: &str) -> String {
    t.obj_for(name, "x86_64-windows-msvc", &[], source)
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The COFF file header of `out`.
fn coff_header(t: &AsmLinks) -> Vec<u8> {
    let image = std::fs::read(t.path("out")).unwrap();
    let pe = u32_at(&image, 60) as usize;
    image[pe + 4..pe + 24].to_vec()
}

/// Librarian mode needs `/lib` as the first argument, so this runs the
/// driver without the `--no-fork` other links put first.
#[test]
fn librarian_mode_is_refused() {
    let Some(t) = setup(&[]) else { return };
    let output = Command::new(t.bald("lld-link"))
        .current_dir(t.path(""))
        .env("BALD_CACHE", "0")
        .args(["/lib", "/out:out.lib", "entry.o"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("use llvm-lib"), "{}", stderr(&output));
    assert!(!t.path("out.lib").exists());
}

#[test]
fn gnu_style_options_are_unknown_to_lld_link() {
    let Some(t) = setup(&[]) else { return };
    let object = pe_object(&t, "mixed", ENTRY);
    for linker in t.lld_pair(Flavor::LldLink) {
        let rejected = t.run(&linker, &["-shared", "/noentry", "/out:out", &object]);
        assert!(!rejected.status.success(), "{}", linker.display());
        assert!(stderr(&rejected).contains("ignoring unknown argument"), "{}", linker.display());
        t.run_ok(&linker, &["/dll", "/noentry", "/out:out", &object]);
        let characteristics = u16::from_le_bytes(coff_header(&t)[18..20].try_into().unwrap());
        assert_ne!(characteristics & 0x2000, 0, "{}: not a DLL", linker.display());
    }
}

#[test]
fn nodefaultlib_matches_the_defaultlib_spelling() {
    let Some(t) = setup(&["llvm-ar"]) else { return };
    let main = pe_object(&t, "main", ".text\n.globl mainCRTStartup\nmainCRTStartup: call foo\nret\n");
    let provider = pe_object(&t, "foo", ".text\n.globl foo\nfoo: ret\n");
    t.tool("llvm-ar", &["rcs", "real.lib", &provider]);
    std::os::unix::fs::symlink("real.lib", t.path("alias.lib")).unwrap();
    for linker in t.lld_pair(Flavor::LldLink) {
        let args = [&["/out:out"][..], &CONSOLE, &[&main, "/defaultlib:alias"]].concat();
        t.run_ok(&linker, &[&args[..], &["/nodefaultlib:real"]].concat());
        let refused = t.run(&linker, &[&args[..], &["/nodefaultlib:alias"]].concat());
        assert!(!refused.status.success(), "{}", linker.display());
        assert!(stderr(&refused).contains("foo"), "{}", linker.display());
    }
}

#[test]
fn an_undersized_load_config_warns_for_each_guard_field() {
    let Some(t) = setup(&[]) else { return };
    for (size, flags, field) in [
        (4, "/guard:cf", "GuardFlags"),
        (0x94, "/guard:cf,longjmp", "GuardLongJumpTargetCount"),
        (0xc0, "/guard:cf,longjmp,ehcont", "GuardEHContinuationCount"),
    ] {
        let object = pe_object(
            &t,
            "config",
            &format!(
                "{ENTRY}.data\n.p2align 3\n.globl _load_config_used\n_load_config_used: .long {size}\n.zero {}\n",
                size - 4
            ),
        );
        for linker in t.lld_pair(Flavor::LldLink) {
            let args = [&["/out:out"][..], &CONSOLE, &[&object, flags]].concat();
            let warned = stderr(&t.run_ok(&linker, &args));
            assert!(
                warned.contains(&format!("structure too small to include {field}")),
                "{}: {warned}",
                linker.display()
            );
            assert!(!t.run(&linker, &[&args[..], &["/WX"]].concat()).status.success(), "{} /WX", linker.display());
        }
    }
}

#[test]
fn global_data_records_live_in_the_globals_stream() {
    let Some(t) = setup(&["llvm-pdbutil"]) else { return };
    t.write("debug.c", "int globalvar=7; int mainCRTStartup(void) { return globalvar; }");
    t.tool("clang", &["--target=x86_64-windows-msvc", "-g", "-gcodeview", "-c", "debug.c", "-o", "debug.obj"]);
    for linker in t.lld_pair(Flavor::LldLink) {
        t.run_ok(&linker, &[&["/out:out.exe"][..], &CONSOLE, &["/debug", "/pdb:out.pdb", "debug.obj"]].concat());
        let modules = t.tool("llvm-pdbutil", &["dump", "-symbols", "out.pdb"]);
        assert!(!modules.contains("S_GDATA32"), "{}", linker.display());
        assert!(t.tool("llvm-pdbutil", &["dump", "-globals", "out.pdb"]).contains("globalvar"), "{}", linker.display());
    }
}

#[test]
fn the_default_timestamp_is_zero_unless_one_is_given() {
    let Some(t) = setup(&[]) else { return };
    let object = pe_object(&t, "timestamp", ENTRY);
    for (flags, expected) in [(&[][..], 0), (&["/timestamp:123456"], 123_456)] {
        t.run_ok(&t.bald("lld-link"), &[&["/out:out"][..], &CONSOLE, &[&object], flags].concat());
        assert_eq!(u32_at(&coff_header(&t), 4), expected, "{flags:?}");
    }
}
