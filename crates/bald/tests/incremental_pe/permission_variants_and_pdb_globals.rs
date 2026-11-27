#![cfg(target_os = "linux")]
//! Incremental lld-link relinks whose edits change `.data` permission
//! variants or PDB global records.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::pe_command;
use std::ffi::OsStr;

fn stderr(t: &AsmLinks, args: &[&str], cache: &OsStr) -> String {
    let output = t.run_cached(&t.bald("lld-link"), args, cache);
    let log = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{args:?}:\n{log}");
    log
}

/// The characteristics of each `.data` section of `out`, sorted.
fn data_characteristics(t: &AsmLinks) -> Vec<u32> {
    let image = std::fs::read(t.path("out")).unwrap();
    let u16_at = |at: usize| usize::from(u16::from_le_bytes(image[at..at + 2].try_into().unwrap()));
    let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
    let table = pe + 24 + u16_at(pe + 20);
    let mut found: Vec<u32> = (0..u16_at(pe + 6))
        .map(|index| table + index * 40)
        .filter(|&at| image[at..at + 8] == *b".data\0\0\0")
        .map(|at| u32::from_le_bytes(image[at + 36..at + 40].try_into().unwrap()))
        .collect();
    found.sort();
    found
}

#[test]
fn incremental_edits_keep_the_matching_permission_variant() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let padding = t.obj_for("padding", "x86_64-windows-msvc", &[], ".section .rdata,\"dr\"\n.space 131072\n");
    let cache = t.path("cache").into_os_string();
    for version in 0..3 {
        let (extra, mut add) = if version == 2 {
            (".section .data$extra,\"dws\"\nextra: .long 4\n", "add extra(%rip),%eax\n".to_owned())
        } else {
            ("", String::new())
        };
        if version > 0 {
            add += ".rept 96\nnop\n.endr\n";
        }
        let object = t.obj_for(
            "change.cgu.1234567.rcgu",
            "x86_64-windows-msvc",
            &[],
            &format!(
                ".text\n.globl entry\nentry: mov plain(%rip),%eax\nadd shared(%rip),%eax\nadd writable(%rip),%eax\n{add}ret\n\
                 .section .data$a,\"dw\"\nplain: .long {}\n.section .data$b,\"dws\"\nshared: .long 2\n\
                 .section .text$w,\"dw\"\nwritable: .long 1\n{extra}",
                39 + 10 * version
            ),
        );
        let args = [
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/opt:noref",
            "--stats",
            "/out:out",
            &object,
            &padding,
        ];
        let linked = stderr(&t, &args, &cache);
        if version == 1 {
            assert!(linked.contains("patch-link:"), "{linked}");
        } else if version == 2 {
            assert!(linked.contains("ordered group spans output sections"), "{linked}");
            assert!(linked.contains("incremental patch declined:") && !linked.contains("patch-link:"), "{linked}");
        }
        assert!(stderr(&t, &args, &cache).contains("null-link:"));
        match pe_command(&t.path("out")) {
            Some(mut command) => {
                let expected = 42 + version * 10 + if version == 2 { 4 } else { 0 };
                assert_eq!(command.status().unwrap().code(), Some(expected), "version {version}");
            }
            None => eprintln!("skipping: no PE runner for version {version}"),
        }
        assert_eq!(data_characteristics(&t), [0xc000_0040, 0xd000_0040], "version {version}");
    }
}

#[test]
fn incremental_pdbs_keep_one_global_record_per_variable() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-pdbutil"], false) else { return };
    let cache = t.path("pdb.cache").into_os_string();
    let args = [
        "/out:out.exe",
        "/subsystem:console",
        "/entry:mainCRTStartup",
        "/debug",
        "/pdb:out.pdb",
        "/incremental",
        "/opt:noicf",
        "debug.obj",
    ];
    let mut globals = String::new();
    for source in [
        "int globalvar=7; int mainCRTStartup(void) { return globalvar; }",
        "struct Pair { int a, b; }; struct Pair globalvar={9,8}; int mainCRTStartup(void) { return globalvar.a; }",
    ] {
        t.write("debug.c", source);
        t.tool("clang", &["--target=x86_64-windows-msvc", "-g", "-gcodeview", "-c", "debug.c", "-o", "debug.obj"]);
        stderr(&t, &args, &cache);
        assert!(!t.tool("llvm-pdbutil", &["dump", "-symbols", "out.pdb"]).contains("S_GDATA32"));
        globals = t.tool("llvm-pdbutil", &["dump", "-globals", "out.pdb"]);
        assert_eq!(globals.matches("`globalvar`").count(), 1, "{globals}");
    }
    // A plain link by the reference and bald also keeps the record out of
    // the module streams.
    let plain: Vec<&str> = args.iter().copied().filter(|arg| *arg != "/incremental").collect();
    for linker in t.lld_pair(Flavor::LldLink) {
        t.run_ok(&linker, &plain);
        assert!(!t.tool("llvm-pdbutil", &["dump", "-symbols", "out.pdb"]).contains("S_GDATA32"), "{linker:?}");
        let plain_globals = t.tool("llvm-pdbutil", &["dump", "-globals", "out.pdb"]);
        assert!(plain_globals.contains("globalvar"), "{linker:?}: {plain_globals}");
    }
    assert!(globals.contains("Pair"), "{globals}");
}
