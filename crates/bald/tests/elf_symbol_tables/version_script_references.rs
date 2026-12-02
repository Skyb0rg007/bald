//! Version scripts naming absent, local, C++ and doubly versioned symbols,
//! and default versions against later archive definitions, compared with
//! GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;

#[test]
fn an_absent_versioned_symbol_fails_lld_by_default_and_either_on_request() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.write("versions", "V1 { global: absent_symbol; };\n");
    for (pair, default_ok) in t.pairs().iter().zip([true, false]) {
        for linker in pair {
            for (flags, ok) in
                [(&[][..], default_ok), (&["--undefined-version"], true), (&["--no-undefined-version"], false)]
            {
                let args = [&["-shared", "entry.o", "--version-script=versions"], flags].concat();
                if ok {
                    t.link_ok(linker, &args);
                } else {
                    t.link_fails(linker, &args, "absent_symbol");
                }
            }
        }
    }
}

#[test]
fn an_archive_default_version_binds_before_a_later_plain_definition() {
    let Some(t) = AsmLinks::ready(&["clang", "ar"], true) else { return };
    let entry = t.obj(
        "main",
        ".text\n.globl _start\n_start: call value\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for (name, symbol, value) in [("versioned", "impl", 7), ("plain", "value", 99)] {
        let extra = if name == "versioned" { ".symver impl,value@@V2\n" } else { "" };
        let obj = t.obj(
            name,
            &format!(".text\n.globl {symbol}\n{symbol}: mov ${value},%eax\nret\n{extra}.section .note.GNU-stack,\"\",@progbits\n"),
        );
        t.archive(name, &[&obj]);
    }
    t.write("v.map", "V2 {};");
    for linker in t.pairs().iter().flatten() {
        t.link_ok(linker, &[&entry, "versioned.a", "plain.a", "--version-script=v.map"]);
        assert_eq!(t.exit_code("out"), Some(7), "{}", linker.display());
    }
}

#[test]
fn an_exact_cpp_version_pattern_must_match_a_definition() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.write("v.map", "V { global: extern \"C++\" { \"provided()\"; }; };");
    let obj = t.obj("cpp", ".text\n.globl _Z8providedv\n_Z8providedv: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    for linker in t.pairs().iter().flatten() {
        t.link_ok(linker, &["-shared", &obj, "--version-script=v.map", "--no-undefined-version"]);
        t.link_fails(linker, &["-shared", "entry.o", "--version-script=v.map", "--no-undefined-version"], "provided()");
    }
}

#[test]
fn lld_warns_of_a_symbol_in_two_versions_and_keeps_the_first() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let obj = t.obj("foo", ".text\n.globl foo\nfoo: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    t.write("v.map", "A { global: foo; }; B { global: foo; };");
    let args = ["-shared", &obj, "--version-script=v.map"];
    for linker in t.lld_pair(Flavor::LdLld) {
        let output = t.link(&linker, &args);
        assert!(output.status.success() && String::from_utf8_lossy(&output.stderr).contains("warning:"));
        assert!(t.readelf("--dyn-syms").contains("foo@@A"), "{}", linker.display());
        let quiet = t.link(&linker, &[&args[..], &["--no-warnings"]].concat());
        assert!(quiet.status.success() && !String::from_utf8_lossy(&quiet.stderr).contains("warning:"));
        assert!(
            !t.link(&linker, &[&args[..], &["--fatal-warnings"]].concat()).status.success(),
            "{}",
            linker.display()
        );
    }
}

#[test]
fn an_absent_local_version_pattern_fails_only_lld() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.write("v.map", "V { local: missing; };");
    let args = ["-shared", "entry.o", "--version-script=v.map"];
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_fails(&linker, &args, "missing");
        t.link_ok(&linker, &[&args[..], &["--undefined-version"]].concat());
    }
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        t.link_ok(&linker, &[&args[..], &["--no-undefined-version"]].concat());
    }
}
