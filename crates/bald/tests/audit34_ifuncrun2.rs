#![cfg(target_os = "linux")]
//! Audit 34, IFUNCRUN2 (round 14, strict criteria): the IFUNCRUN run-time
//! matrix (every IFUNC kind x reference form x option x output kind, both
//! personalities, glibc 2.39 under qemu-user) completed on ARM/Thumb,
//! ppc64le, ppc64 ELFv1, ppc32, s390x, LoongArch64 and sparc64, plus `-r`
//! links crossed between bald and the reference linkers, `--wrap` of an
//! IFUNC, executable `--defsym` aliases of a library's IFUNC and
//! `--hash-style` / `-z pack-relative-relocs` variants. The tests here are
//! minimized divergences that need no sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Compile C `source` for `target` with clang (`-O1 -fPIC`) into `name`.o.
    fn cc(&self, target: &str, name: &str, source: &str) -> String {
        self.cc_pic(target, name, source, "-fPIC")
    }

    fn cc_pic(&self, target: &str, name: &str, source: &str, pic: &str) -> String {
        std::fs::write(self.path(&format!("{name}.c")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("clang")
            .args([
                &format!("--target={target}"),
                "-O1",
                pic,
                "-fno-asynchronous-unwind-tables",
                "-c",
                &format!("{name}.c"),
                "-o",
                &obj,
            ])
            .args((target == "powerpc-linux-gnu" && pic == "-fpic").then_some("-msecure-plt"))
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor))
            .args(["--no-fork", "--threads=1"])
            .arg(if flavor == "ld.lld" { "--personality=lld" } else { "--personality=gnu" })
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("llvm-readelf").args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `(type, value)` of a symbol in an input or output image.
    fn symbol(&self, image: &str, name: &str, dynamic: bool) -> (String, u64) {
        let table = self.readelf(&[if dynamic { "--dyn-syms" } else { "--symbols" }, "-W", image]);
        let line = table
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name} in {image}:\n{table}"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields[3].to_string(), u64::from_str_radix(fields[1], 16).unwrap())
    }
    fn dynsym(&self, image: &str, name: &str) -> (String, u64) {
        self.symbol(image, name, true)
    }
    fn link_mode(&self, target: &str, lld: bool, reference: bool, args: &[&str]) -> bool {
        if !reference {
            self.link(if lld { "ld.lld" } else { "ld" }, args);
            return true;
        }
        let (program, emulation) = if lld {
            (bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld), None)
        } else if target == "powerpc-linux-gnu" && have("powerpc-linux-gnu-ld") {
            (PathBuf::from("powerpc-linux-gnu-ld"), None)
        } else if target == "powerpc-linux-gnu" && have("powerpc64le-linux-gnu-ld") {
            (PathBuf::from("powerpc64le-linux-gnu-ld"), Some("elf32ppclinux"))
        } else if target == "sparc64-linux-gnu" && have("sparc64-linux-gnu-ld") {
            (PathBuf::from("sparc64-linux-gnu-ld"), None)
        } else {
            eprintln!("skipping {target} GNU reference: cross linker missing");
            return false;
        };
        let mut command = Command::new(program);
        if let Some(emulation) = emulation {
            command.args(["-m", emulation]);
        }
        let out = command.args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{command:?}: {}", String::from_utf8_lossy(&out.stderr));
        true
    }

    /// The dynamic relocation record that applies at `offset` in `image`.
    fn record_at(&self, image: &str, offset: u64) -> String {
        let records = self.readelf(&["-r", "-W", image]);
        records
            .lines()
            .find(|line| line.split_whitespace().next().and_then(|o| u64::from_str_radix(o, 16).ok()) == Some(offset))
            .unwrap_or_else(|| panic!("no dynamic relocation at {offset:#x} in {image}:\n{records}"))
            .to_string()
    }
}

/// A library whose protected IFUNC `g` has its address stored in a data
/// word (`lib_word`) and loaded from the GOT (`lib_addr`). An executable
/// that compares `&g` with `lib_word` and `lib_addr()` must find them equal.
const PROTECTED_IFUNC_LIBRARY: &str = r#"
static int impl(void) { return 7; }
static void *res(void) { return (void *)impl; }
__attribute__((visibility("protected"))) int g(void) __attribute__((ifunc("res")));
void *lib_word = (void *)g;
void *lib_addr(void) { void *x = (void *)g; __asm__ volatile("" :: "r"(x)); return x; }
"#;

// Keep these definitions separate from their address-taking users: LLVM can
// lower a same-TU IFUNC address to an ordinary FUNC trampoline before linking.
const IFUNC_DEFINITION: &str = r#"
static int impl(void) { return 7; }
static void *res(void) { return (void *)impl; }
__attribute__((visibility("protected"))) int g(void) __attribute__((ifunc("res")));
"#;
const IFUNC_USES: &str = r#"
extern int g(void);
void *lib_word = (void *)g;
void *lib_addr(void) { void *x = (void *)g; __asm__ volatile("" :: "r"(x)); return x; }
"#;

#[test]
fn a34_ifuncrun2_01_bsymbolic_protected_ifunc_library_address_matches_its_export() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    for (target, policy) in [
        ("powerpc-linux-gnu", "-Bsymbolic"),
        ("powerpc-linux-gnu", "-Bsymbolic-functions"),
        ("sparc64-linux-gnu", "-Bsymbolic"),
    ] {
        let definition = case.cc(target, "definition", IFUNC_DEFINITION);
        assert_eq!(case.symbol(&definition, "g", false).0, "IFUNC");
        let uses = case.cc(target, "uses", IFUNC_USES);
        for reference in [false, true] {
            let image = "library.so";
            if case.link_mode(target, false, reference, &["-shared", policy, "-o", image, &definition, &uses]) {
                let (kind, resolver) = case.dynsym(image, "g");
                assert_eq!(kind, "IFUNC");
                assert_resolver_word(&case, target, image, "lib_word", resolver);
            }
        }
    }
}

fn assert_resolver_word(case: &Case, target: &str, image: &str, name: &str, resolver: u64) {
    let (_, address) = case.dynsym(image, name);
    let record = case.record_at(image, address);
    let fields: Vec<_> = record.split_whitespace().collect();
    let info = u64::from_str_radix(fields[1], 16).unwrap();
    let symbol = if name == "alias_word" { "alias" } else { "g" };
    // GNU SPARC can leave the IFUNC word symbolic: the loader resolves the
    // named IFUNC instead of using an anonymous local resolver record.
    if target == "sparc64-linux-gnu" && info >> 32 != 0 && info & 0xffff_ffff == 32 {
        assert!(record.contains(&format!(" {symbol} + 0")), "{record}");
        return;
    }
    // Some LLVM versions print SPARC IRELATIVE as Unknown: check the wire
    // type and zero symbol index, not the reader's relocation spelling.
    assert_eq!(info, if target == "powerpc-linux-gnu" { 248 } else { 249 }, "{record}");
    assert_eq!(fields.last().and_then(|value| u64::from_str_radix(value, 16).ok()), Some(resolver), "{record}");
}

#[test]
fn protected_ifunc_native_aliases_keep_local_resolver_records() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    // The assembler alias is deliberately IFUNC. A C alias attribute may
    // instead name an LLVM-generated ordinary-function trampoline.
    let definitions = format!(
        "{IFUNC_DEFINITION}\n__asm__(\".globl alias\\n.protected alias\\n.type alias,@gnu_indirect_function\\n.set alias,g\\n\");\n"
    );
    let users = format!("{IFUNC_USES}\nextern int alias(void); void *alias_word=(void*)alias;\n");
    std::fs::write(case.path("list"), "{ lib_addr; };\n").unwrap();
    for (target, pic) in
        [("powerpc-linux-gnu", "-fPIC"), ("powerpc-linux-gnu", "-fpic"), ("sparc64-linux-gnu", "-fPIC")]
    {
        let definition = case.cc_pic(target, "definitions", &definitions, pic);
        let symbol = case.symbol(&definition, "g", false);
        assert_eq!(symbol.0, "IFUNC");
        assert_eq!(case.symbol(&definition, "alias", false), symbol);
        let uses = case.cc_pic(target, "uses", &users, pic);
        for policy in ["-Bsymbolic", "-Bsymbolic-functions", "--dynamic-list=list"] {
            // LLD's PPC canonical-stub rule is a separate positive control.
            // Its SPARC backend rejects these R_SPARC_64 IFUNC words.
            for lld in [false, true].into_iter().filter(|lld| !lld || target == "powerpc-linux-gnu") {
                for reference in [false, true] {
                    let image = "library.so";
                    if !case.link_mode(target, lld, reference, &["-shared", policy, "-o", image, &definition, &uses]) {
                        continue;
                    }
                    let global = case.dynsym(image, "g");
                    let alias = case.dynsym(image, "alias");
                    if !lld {
                        assert_eq!(global.0, "IFUNC");
                        assert_eq!(alias, global);
                        for name in ["lib_word", "alias_word"] {
                            assert_resolver_word(&case, target, image, name, global.1);
                        }
                    } else {
                        assert_eq!(global.0, "FUNC");
                        assert_eq!(alias.0, "FUNC");
                        for (name, entry) in [("lib_word", global.1), ("alias_word", alias.1)] {
                            let (_, address) = case.dynsym(image, name);
                            let record = case.record_at(image, address);
                            let fields: Vec<_> = record.split_whitespace().collect();
                            assert_eq!(u64::from_str_radix(fields[1], 16).unwrap(), 22, "{record}");
                            assert_eq!(
                                fields.last().and_then(|value| u64::from_str_radix(value, 16).ok()),
                                Some(entry),
                                "{record}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn compiler_generated_ifunc_addresses_keep_their_input_symbol_types() {
    if !have("clang") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    std::fs::write(case.path("list"), "{ lib_addr; };\n").unwrap();
    for (target, pic) in
        [("powerpc-linux-gnu", "-fPIC"), ("powerpc-linux-gnu", "-fpic"), ("sparc64-linux-gnu", "-fPIC")]
    {
        // Preserve both original same-TU fixtures, with and without a C alias.
        // An implementation known to the compiler can use a plain RELATIVE.
        for with_alias in [false, true] {
            let source = if with_alias {
                format!(
                    "{PROTECTED_IFUNC_LIBRARY}\nextern int alias(void) __attribute__((alias(\"g\")));\nvoid *alias_word=(void*)alias;\n"
                )
            } else {
                PROTECTED_IFUNC_LIBRARY.to_owned()
            };
            let object = case.cc_pic(target, "compiler", &source, pic);
            assert_eq!(case.symbol(&object, "g", false).0, "IFUNC");
            let alias_kind = with_alias.then(|| case.symbol(&object, "alias", false).0);
            assert!(alias_kind.as_deref().is_none_or(|kind| matches!(kind, "FUNC" | "IFUNC")));
            for policy in ["-Bsymbolic", "-Bsymbolic-functions", "--dynamic-list=list"] {
                for reference in [false, true] {
                    let image = "compiler.so";
                    if !case.link_mode(target, false, reference, &["-shared", policy, "-o", image, &object]) {
                        continue;
                    }
                    let (kind, resolver) = case.dynsym(image, "g");
                    assert_eq!(kind, "IFUNC");
                    let alias = with_alias.then(|| case.dynsym(image, "alias"));
                    if let Some(alias) = &alias {
                        assert_eq!(Some(alias.0.as_str()), alias_kind.as_deref());
                    }
                    let implementation = case.symbol(image, "impl", false);
                    assert_eq!(implementation.0, "FUNC");
                    for name in ["lib_word", "alias_word"].into_iter().filter(|name| with_alias || *name == "lib_word")
                    {
                        let (_, address) = case.dynsym(image, name);
                        let record = case.record_at(image, address);
                        let fields: Vec<_> = record.split_whitespace().collect();
                        if u64::from_str_radix(fields[1], 16).unwrap() == 22 {
                            let expected = if name == "alias_word" {
                                alias
                                    .as_ref()
                                    .filter(|alias| alias.0 == "FUNC")
                                    .map_or(implementation.1, |alias| alias.1)
                            } else {
                                implementation.1
                            };
                            assert_eq!(
                                fields.last().and_then(|value| u64::from_str_radix(value, 16).ok()),
                                Some(expected),
                                "{record}"
                            );
                        } else {
                            assert!(
                                name != "alias_word" || alias_kind.as_deref() == Some("IFUNC"),
                                "ordinary FUNC alias must use a local RELATIVE record: {record}"
                            );
                            assert_resolver_word(&case, target, image, name, resolver);
                        }
                    }
                }
            }
        }
    }
}
