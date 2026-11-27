//! Which of several same-named archives `-l` finds through repeated and
//! empty `-L`, `-Y`, `--sysroot` with `-L=`, and the current directory.

use bald_test_support_host_tools::asm_links::AsmLinks;

/// LLD searches an empty `-L` as the current directory; GNU ld ignores it.
#[test]
fn library_directories_y_paths_and_sysroot_choose_the_reference_archive() {
    let Some(t) = AsmLinks::ready(&["clang", "ar"], true) else { return };
    let start =
        t.obj("entry-choice", ".text\n.globl _start\n_start: call choice\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    for (folder, value) in [("a", 11), ("b", 22), (".", 33), ("sysroot/usr/lib", 44)] {
        std::fs::create_dir_all(t.path(folder)).unwrap();
        let obj =
            t.obj(&format!("{folder}/choice"), &format!(".text\n.globl choice\nchoice: mov ${value},%eax\nret\n"));
        t.tool("ar", &["rcs", &format!("{folder}/libchoice.a"), &obj]);
    }
    let sysroot = format!("--sysroot={}", t.path("sysroot").display());
    let cases: [(&[&str], i32); 6] = [
        (&["-La", "-Lb"], 11),
        (&["-Lb", "-La"], 22),
        (&["-La", "-La", "-Lb"], 11),
        (&["-L.", "-La"], 33),
        (&["-L", "", "-Lb"], 22),
        (&[&sysroot, "-L=/usr/lib"], 44),
    ];
    let gnu_only: [(&[&str], i32); 6] = [
        (&["-Y", "b:a"], 22),
        (&["-Y", ":b"], 22),
        (&["-Y", "b:"], 22),
        (&["-Y", "P,b", "-La"], 11),
        (&["-La", "-Y", "P,b"], 11),
        (&["-Y", "a", "-Y", "b"], 22),
    ];
    let [gnu, lld, bald, bald_lld] = t.gnu_lld_and_bald();
    for (linker, is_lld) in [(gnu, false), (lld, true), (bald, false), (bald_lld, true)] {
        let extras: &[(&[&str], i32)] = if is_lld { &[] } else { &gnu_only };
        for (flags, value) in cases.iter().chain(extras) {
            t.link_to_ok(&linker, "choice", &[flags, &[&start, "-lchoice"][..]].concat(), false);
            let expected = if is_lld && *flags == ["-L", "", "-Lb"] { 33 } else { *value };
            assert_eq!(t.exit_code("choice"), Some(expected), "{} {flags:?}", linker.display());
        }
    }
}
