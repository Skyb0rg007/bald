#![cfg(target_os = "linux")]

use bald_test_support_base::elf_tools::available;

use crate::support::Case;

impl Case {
    /// Value of the static symbol `name` in `image`.
    fn static_symbol(&self, image: &str, name: &str) -> u64 {
        let table = self.readelf(&["-s", "-W", image]);
        let line = table
            .lines()
            .find(|line| line.split_whitespace().nth(7) == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name} in {image}:\n{table}"));
        u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
    }

    fn records_at(&self, image: &str, offset: u64) -> Vec<String> {
        self.readelf(&["-r", "-W", image])
            .lines()
            .filter(|line| line.split_whitespace().next().and_then(|o| u64::from_str_radix(o, 16).ok()) == Some(offset))
            .map(str::to_string)
            .collect()
    }
}

/// An executable that takes the address of an undefined weak function both
/// in code (`wf ? wf() : 0`, also the PLT call that makes `wf` dynamic) and
/// in a writable data word (`dp`).
const WEAK_DATA_WORD: &str = r#"
extern int wf(void) __attribute__((weak));
int (*dp)(void) = wf;
int main(void) { return wf ? wf() : 0; }
"#;

/// GNU ld 2.44's ARM, ppc32, s390x and sparc64 back ends resolve an absolute
/// data word naming an undefined weak symbol in a position-dependent
/// executable to 0 at link time and emit no dynamic record for it (only ppc64
/// keeps a symbolic `R_PPC64_ADDR64`; LLD 23 emits none anywhere), so the
/// word agrees with the code's own `&wf`, which is a link-time 0 as well.
/// Observed under qemu-user with glibc 2.39 (`-fno-pie` program,
/// `LD_PRELOAD=libw.so`): GNU ld 2.44 prints `dp=null ... eq dp=0` and calls
/// through `dp`, on all four targets.
#[test]
fn a34_weakrun_01_gnu_nopie_data_word_naming_an_undefined_weak_gets_no_dynamic_record() {
    if !available("clang") || !available("llvm-readelf") {
        println!("skipping: clang or llvm-readelf missing");
        return;
    }
    let mut bad = Vec::new();
    for (target, interp) in [
        ("armv7a-linux-gnueabihf", "/lib/ld-linux-armhf.so.3"),
        ("powerpc-linux-gnu", "/lib/ld.so.1"),
        ("s390x-linux-gnu", "/lib/ld64.so.1"),
        ("sparc64-linux-gnu", "/lib64/ld-linux.so.2"),
    ] {
        let case = Case::new();
        let main = case.cc(target, &["-fno-pie"], "m", WEAK_DATA_WORD);
        let lib = case.cc(target, &["-fPIC"], "s", "int other(void) { return 1; }\n");
        case.link("ld", &["-shared", &lib, "-o", "libs.so", "-soname", "libs.so"]);
        case.link("ld", &[&main, "libs.so", "-e", "main", "--dynamic-linker", interp, "-o", "e"]);
        let dp = case.static_symbol("e", "dp");
        let records = case.records_at("e", dp);
        if !records.is_empty() {
            bad.push(format!("{target}: loader record at dp ({dp:#x}): {records:?}"));
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 writes 0 into a non-PIE data word naming an undefined weak, with no dynamic record:\n{}",
        bad.join("\n")
    );
}
