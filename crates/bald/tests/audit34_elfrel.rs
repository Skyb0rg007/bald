#![cfg(target_os = "linux")]
//! Round-34 audit: ELF relocatable output (`-r`) in both personalities,
//! checked against GNU ld 2.42/2.44 and ld.lld 23 (expected values are
//! theirs).

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_executable;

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

    /// Assemble `source` with `llvm-mc -triple triple` into `name.o`.
    fn assemble(&self, triple: &str, name: &str, source: &str) {
        std::fs::write(self.dir.join(format!("{name}.s")), source).unwrap();
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &format!("{name}.o")])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Run bald as `linker` with `args` (which name the output).
    fn link(&self, linker: &str, args: &[&str]) {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `llvm-readelf` output for `file` with `flag`.
    fn readelf(&self, flag: &str, file: &str) -> String {
        let out = Command::new("llvm-readelf").args([flag, file]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// `(type, name)` of each `.symtab` entry of `file`, in table order.
    fn symbols(&self, file: &str) -> Vec<(String, String)> {
        self.readelf("-s", file)
            .lines()
            .filter(|line| line.trim_start().split(':').next().is_some_and(|n| n.parse::<u32>().is_ok()))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields[3].to_string(), fields.get(7).copied().unwrap_or("").to_string())
            })
            .collect()
    }

    /// `sh_size` of the section `name` in `file`.
    fn section_size(&self, file: &str, name: &str) -> u64 {
        let text = self.readelf("-SW", file);
        let row = text
            .lines()
            .find(|line| line.split_whitespace().any(|field| field == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = row.split_whitespace().skip_while(|field| *field != name).collect();
        u64::from_str_radix(fields[4], 16).unwrap()
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Severity: wrong-output (low; symbol attribution).
///
/// Reference: GNU ld 2.42 (`elf_link_input_bfd`) writes an `STT_FILE` symbol
/// named after the input file (basename, or the archive member name) in
/// front of the local symbols of every input that has locals but no
/// `STT_FILE` of its own, in `-r` exactly as in final links (bald's GNU
/// personality does it for final links). Without it, the locals of such an
/// input are attributed to whichever `STT_FILE` precedes them, i.e. to the
/// previous input's source file.
///
/// Repro: `printf '.file "c.c"\n.text\n.globl c\nc: ret\nlc: ret\n' |
/// llvm-mc -filetype=obj -o c.o; printf '.text\n.globl a\na: ret\nla: ret\n' |
/// llvm-mc -filetype=obj -o a.o; ld -r c.o a.o -o r.o` → GNU ld 2.42
/// `.symtab`: `FILE c.c, lc, FILE a.o, la`; bald as `ld`: `FILE c.c, lc, la`
/// (`la` now belongs to `c.c`).
///
/// Offender: `bald-output-rel-plan` `plan` (the per-file local-symbol loop
/// never synthesizes the `STT_FILE` that `bald-layout-assign-locals`
/// adds for final links).
#[test]
fn gnu_partial_link_names_inputs_without_a_file_symbol() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble("x86_64", "c", ".file \"c.c\"\n.text\n.globl c\nc: ret\nlc: ret\n");
    case.assemble("x86_64", "a", ".text\n.globl a\na: ret\nla: ret\n");
    case.link("ld", &["-r", "c.o", "a.o", "-o", "r.o"]);
    let locals: Vec<(String, String)> = case
        .symbols("r.o")
        .into_iter()
        .filter(|(kind, name)| !name.is_empty() && kind != "SECTION" && name != "a" && name != "c")
        .collect();
    let expected: Vec<(String, String)> = [("FILE", "c.c"), ("NOTYPE", "lc"), ("FILE", "a.o"), ("NOTYPE", "la")]
        .iter()
        .map(|(kind, name)| (kind.to_string(), name.to_string()))
        .collect();
    assert_eq!(locals, expected);
}

/// Severity: wrong-output (low; partial-object size, duplicated strings and
/// constants survive).
///
/// Reference: LLD 23 merges `SHF_MERGE` input sections in relocatable links
/// as in final links (`shouldMerge` skips merging for `-O0` only when not
/// `-r`), so two objects' `.rodata.str1.1` holding `"dup"` and `"dup","up"`
/// give a 7-byte `dup\0up\0` section in `ld.lld -r` output, also at `-O0`
/// (the same for `.debug_str`/`.debug_line_str`). GNU ld 2.42 keeps `-r`
/// merge sections unmerged, which bald's GNU personality matches.
///
/// Repro: `printf '.section .rodata.str1.1,"aMS",@progbits,1\n.asciz
/// "dup"\n' | as -o m1.o; printf '... .asciz "dup"\n.asciz "up"\n' | as -o
/// m2.o; ld.lld -r m1.o m2.o -o r.o` → LLD 23 `.rodata.str1.1` size 7; bald as
/// `ld.lld` size 0xb (plain concatenation).
///
/// Offender: the relocatable path never classifies `SHF_MERGE` inputs as
/// merge sections (`bald-layout-bin-classify` `PreSec::Merge` is
/// final-link-only; `bald-output-rel` copies merge inputs whole).
#[test]
fn lld_partial_link_merges_mergeable_strings() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    let section = ".section .rodata.str1.1,\"aMS\",@progbits,1\n";
    case.assemble("x86_64", "m1", &format!("{section}.asciz \"dup\"\n"));
    case.assemble("x86_64", "m2", &format!("{section}.asciz \"dup\"\n.asciz \"up\"\n"));
    case.link("ld.lld", &["-r", "m1.o", "m2.o", "-o", "r.o"]);
    assert_eq!(case.section_size("r.o", ".rodata.str1.1"), 7);
}

/// Severity: wrong-output (a later `-shared` link stops exporting the
/// function).
///
/// Reference: GNU ld 2.44 (powerpc64, ELFv1) `-r` writes the input symbol
/// table: an object whose `.opd` descriptor `f` has no `.f` code-entry
/// symbol gets no `.f` in the partial object (LLD 23 has no ELFv1 support).
/// bald's input rewrite (`dot_entries`) synthesizes `.f` as a HIDDEN global
/// alias for old ELFv1 callers, and under `-r` that synthetic symbol is
/// written into the partial object. A later `powerpc64-linux-gnu-ld -shared
/// r.o e.o`, where `e.o` defines `f` and `.f` itself, then merges the
/// hidden visibility into `.f`, and GNU's ppc64 backend hides `f` with it:
/// neither appears in `.dynsym` (with GNU's own `-r` output, or the original
/// object, both are exported).
///
/// Repro: `printf '.section .opd,"aw"\n.p2align 3\n.weak f\n.type
/// f,@function\nf: .quad .Lf, .TOC.@tocbase, 0\n.text\n.Lf: blr\n' |
/// llvm-mc -triple powerpc64 -filetype=obj -o w.o; ld -r w.o -o r.o` →
/// bald (`ld` and `ld.lld`): `.symtab` has `FUNC WEAK HIDDEN .text .f`;
/// GNU ld 2.44: no `.f`.
///
/// Offender: `bald-input-ppc64-opd` `dot_entries`, which runs for
/// relocatable links too.
#[test]
fn ppc64_elfv1_partial_link_adds_no_synthetic_dot_symbols() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble(
        "powerpc64",
        "w",
        ".section .opd,\"aw\"\n.p2align 3\n.weak f\n.type f,@function\nf: .quad .Lf, .TOC.@tocbase, 0\n\
         .text\n.Lf: blr\n",
    );
    for linker in ["ld", "ld.lld"] {
        case.link(linker, &["-r", "w.o", "-o", "r.o"]);
        let names: Vec<String> = case.symbols("r.o").into_iter().map(|(_, name)| name).collect();
        assert!(!names.iter().any(|name| name == ".f"), "{linker}: {names:?}");
        assert!(names.iter().any(|name| name == "f"), "{linker}: {names:?}");
    }
}
