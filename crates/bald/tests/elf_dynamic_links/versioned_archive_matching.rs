//! Neighbor cases for version-suffixed archive and C++ script matching.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::{Command, Output};

fn object(t: &TestDir, name: &str, text: &str) {
    std::fs::write(t.path(name), text).unwrap();
    let compiler = if name.ends_with(".cc") { "g++" } else { "gcc" };
    output_ok(
        Command::new(compiler).current_dir(t.dir.path()).args(["-fPIC", "-c", name, "-o", &format!("{name}.o")]),
        compiler,
    );
}
fn archive(t: &TestDir, name: &str, members: &[&str]) {
    output_ok(Command::new("ar").current_dir(t.dir.path()).args(["rcs", name]).args(members), "ar");
}
fn link(t: &TestDir, reference: bool, inputs: &[&str]) -> Output {
    let mut command = if reference {
        reference_lld(Flavor::LdLld)
    } else {
        let path = t.path("ld.lld");
        if !path.exists() {
            std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        }
        Command::new(path)
    };
    command
        .current_dir(t.dir.path())
        .env("BALD_CACHE", "0")
        .args(["-shared", "--fatal-warnings", "--version-script", "v.map", "main.c.o"])
        .args(inputs)
        .args(["-o", if reference { "ref.so" } else { "bald.so" }])
        .output()
        .unwrap()
}
fn compare(t: &TestDir, inputs: &[&str], success: bool, diagnostic: &str) {
    for reference in [true, false] {
        let output = link(t, reference, inputs);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), success, "reference={reference}, inputs={inputs:?}: {stderr}");
        if !success {
            assert!(stderr.contains(diagnostic), "reference={reference}: {stderr}");
        }
    }
}
fn fixture(map: &str) -> TestDir {
    let t = TestDir::new();
    object(&t, "main.c", "int used(void) {return 1;}");
    std::fs::write(t.path("v.map"), map).unwrap();
    t
}
const C_MAP: &str = "V1 {global: used; foo; local:*;}; V2 {global:foo;} V1;";

#[test]
fn lazy_plain_names_still_warn_but_default_aliases_own_collisions() {
    let t = fixture(C_MAP);
    object(&t, "plain.c", "int foo(void) {return 2;}");
    object(&t, "versioned.c", "int impl(void) {return 3;} __asm__(\".symver impl, foo@@V2\");");
    archive(&t, "plain.a", &["plain.c.o"]);
    compare(&t, &["plain.a"], false, "attempt to reassign symbol 'foo'");
    for (name, members) in
        [("forward.a", ["plain.c.o", "versioned.c.o"]), ("reverse.a", ["versioned.c.o", "plain.c.o"])]
    {
        archive(&t, name, &members);
        compare(&t, &[name], true, "");
    }
    archive(&t, "versioned.a", &["versioned.c.o"]);
    compare(&t, &["plain.c.o", "versioned.a"], true, "");
    compare(&t, &["versioned.a", "plain.c.o"], true, "");
}

#[test]
fn cxx_default_lazy_versions_match_demangled_names_without_extraction() {
    let t = fixture("V1 {global: used; local:*;}; V2 {global: extern \"C++\" {\"ns::foo(int)\";};} V1;");
    object(
        &t,
        "versioned.cc",
        "namespace ns {int impl(int x) {return x;}} __asm__(\".symver _ZN2ns4implEi, _ZN2ns3fooEi@@V2\");",
    );
    archive(&t, "versioned.a", &["versioned.cc.o"]);
    compare(&t, &["versioned.a"], true, "");
    // This spelling remains lazy: listing it in the map must not extract it.
    for file in ["ref.so", "bald.so"] {
        let symbols = output_ok(Command::new("readelf").args(["-Ws"]).arg(t.path(file)), "readelf");
        assert!(!String::from_utf8_lossy(&symbols.stdout).contains("_ZN2ns3fooEi"));
    }
}

#[test]
fn cxx_plain_duplicates_and_undefined_names_keep_their_errors() {
    let t = fixture(
        "V1 {global:used; extern \"C++\" {\"ns::foo(int)\";}; local:*;}; V2 {global:extern \"C++\" {\"ns::foo(int)\";};} V1;",
    );
    object(&t, "plain.cc", "namespace ns {int foo(int x) {return x;}}");
    archive(&t, "plain.a", &["plain.cc.o"]);
    compare(&t, &["plain.a"], false, "attempt to reassign symbol 'ns::foo(int)'");
    std::fs::write(t.path("v.map"), "V1 {global:used; extern \"C++\" {\"ns::missing(int)\";}; local:*;};").unwrap();
    compare(&t, &["plain.a"], false, "ns::missing(int)");
}

#[test]
fn cxx_nondefault_lazy_versions_do_not_supply_plain_aliases() {
    let t = fixture("V1 {global:used; local:*;}; V2 {global:extern \"C++\" {\"ns::foo(int)\";};} V1;");
    object(
        &t,
        "versioned.cc",
        "namespace ns {int impl(int x) {return x;}} __asm__(\".symver _ZN2ns4implEi, _ZN2ns3fooEi@V1\");",
    );
    archive(&t, "versioned.a", &["versioned.cc.o"]);
    compare(&t, &["versioned.a"], false, "ns::foo(int)");
}
