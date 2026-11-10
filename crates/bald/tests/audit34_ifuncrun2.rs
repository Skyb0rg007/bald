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
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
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

    /// `(type, value)` of the dynamic symbol `name` in `image`.
    fn dynsym(&self, image: &str, name: &str) -> (String, u64) {
        let table = self.readelf(&["--dyn-syms", "-W", image]);
        let line = table
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("no dynamic symbol {name} in {image}:\n{table}"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields[3].to_string(), u64::from_str_radix(fields[1], 16).unwrap())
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

/// Severity: wrong-output (run time: two addresses for one function).
/// Category A.
///
/// Reference rule: a function has one address in every module (C11 6.5.9).
/// When a library exports an IFUNC as `STT_GNU_IFUNC`, another module that
/// takes `&g` gets the resolver's result (glibc runs the resolver for the
/// executable's `R_*_GLOB_DAT g`), so the library's own GOT slots and data
/// words naming `g` must hold that result too: GNU ld 2.44 writes
/// `R_PPC_IRELATIVE` / `R_SPARC_IRELATIVE` records with the resolver as
/// addend (or a symbolic `R_SPARC_64 g`) for a protected IFUNC under
/// `-Bsymbolic`, and bald's GNU mode does so without `-Bsymbolic` and for a
/// default-visibility IFUNC (which it then exports as `FUNC` at its `.iplt`
/// stub, so both sides agree on the stub).
///
/// Repro (glibc 2.39, qemu-user): `PROTECTED_IFUNC_LIBRARY` linked
/// `ld -shared -Bsymbolic` (or `-Bsymbolic-functions`), and a PIE that
/// prints `&g == lib_word` and `&g == lib_addr()`: GNU ld 2.44 prints
/// `1 1` on ppc32 and sparc64; bald's GNU mode prints `0 0` (all calls
/// still return 7). The library's GOT slot and `lib_word` get
/// `R_*_RELATIVE` to the library's `.iplt` stub while `g` stays exported as
/// `IFUNC` at the resolver, so the executable's `&g` is `impl` and the
/// library's is the stub. bald's ld.lld mode prints `1 1`; on ARM,
/// AArch64, x86-64, ppc64le, s390x and LoongArch64 bald routes the
/// library's words through the resolver and is unaffected. Seen in
/// the IFUNCRUN matrix as `a_p ... eq ===XXX===` for every sparc64 and ppc32
/// PIE whose libraries use `-Bsymbolic` or `-Bsymbolic-functions`.
///
/// Offender: `crates/bald-output-dyn-symbols/src/lib.rs` (the `pic_ifunc`
/// rule `!layout.lld && layout.shared && g.visibility() == 3` exports a
/// GNU-mode protected IFUNC at its resolver) disagrees with the binding
/// chosen by `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (a protected IFUNC is preemptible only when
/// neither `-Bsymbolic` nor a symbolic dynamic list is in effect; otherwise
/// its GOT slots and words bind to the `.iplt` stub, as for a hidden one).
#[test]
fn a34_ifuncrun2_01_bsymbolic_protected_ifunc_library_address_matches_its_export() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    for (target, bsymbolic) in [
        ("powerpc-linux-gnu", "-Bsymbolic"),
        ("powerpc-linux-gnu", "-Bsymbolic-functions"),
        ("sparc64-linux-gnu", "-Bsymbolic"),
    ] {
        let obj = case.cc(target, target, PROTECTED_IFUNC_LIBRARY);
        let image = format!("{target}{bsymbolic}.so");
        case.link("ld", &["-shared", bsymbolic, "-o", &image, &obj]);
        let (kind, value) = case.dynsym(&image, "g");
        let (_, word) = case.dynsym(&image, "lib_word");
        let record = case.record_at(&image, word);
        let fields: Vec<&str> = record.split_whitespace().collect();
        let addend = fields.last().and_then(|a| u64::from_str_radix(a, 16).ok());
        // LLVM versions that predate SPARC IRELATIVE print "Unknown"; require
        // the precise ABI wire type and zero symbol index, never that label.
        let info = u64::from_str_radix(fields[1], 16).unwrap();
        let (irelative, absolute, shift) = if target == "powerpc-linux-gnu" { (248, 1, 8) } else { (249, 32, 32) };
        // The address other modules get for `g`, and the one `lib_word` gets.
        let consistent = if kind == "IFUNC" {
            info == irelative && addend == Some(value)
                || info >> shift != 0 && info & ((1u64 << shift) - 1) == absolute && record.contains(" g + 0")
        } else {
            info == 22 && addend == Some(value)
        };
        assert!(
            consistent,
            "{target} GNU-mode -shared {bsymbolic}: `g` is exported as {kind} at {value:#x}, so another \
             module's &g is {}, but the library's `lib_word` gets `{record}` -- a different address for \
             the same function (GNU ld 2.44 writes an IRELATIVE with the resolver as addend)",
            if kind == "IFUNC" { "the resolver's result" } else { "that address" }
        );
    }
}

#[test]
fn protected_ifunc_native_aliases_keep_local_resolver_records() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let source = format!(
        "{PROTECTED_IFUNC_LIBRARY}\nextern int alias(void) __attribute__((alias(\"g\")));\nvoid *alias_word = (void *)alias;\n"
    );
    std::fs::write(case.path("list"), "{ lib_addr; };\n").unwrap();
    for (target, pic) in
        [("powerpc-linux-gnu", "-fPIC"), ("powerpc-linux-gnu", "-fpic"), ("sparc64-linux-gnu", "-fPIC")]
    {
        let object = case.cc_pic(target, &format!("{target}{pic}"), &source, pic);
        for policy in ["-Bsymbolic", "-Bsymbolic-functions", "--dynamic-list=list"] {
            let image = format!("{target}{pic}-{policy}.so");
            case.link("ld", &["-shared", policy, "-o", &image, &object]);
            let (kind, resolver) = case.dynsym(&image, "g");
            assert_eq!(kind, "IFUNC");
            assert_eq!(case.dynsym(&image, "alias"), (kind, resolver));
            for name in ["lib_word", "alias_word"] {
                let (_, address) = case.dynsym(&image, name);
                let record = case.record_at(&image, address);
                let info = u64::from_str_radix(record.split_whitespace().nth(1).unwrap(), 16).unwrap();
                let expected = if target == "powerpc-linux-gnu" { 248 } else { 249 };
                assert_eq!(info, expected, "{target} {pic} {policy} {name}: {record}");
                assert_eq!(
                    record.split_whitespace().last().and_then(|value| u64::from_str_radix(value, 16).ok()),
                    Some(resolver),
                    "{target} {policy} {name}: {record}",
                );
            }
        }
    }
}
