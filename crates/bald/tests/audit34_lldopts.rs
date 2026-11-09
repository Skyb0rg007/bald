#![cfg(target_os = "linux")]
//! Round-34 audit of how ELF options change the output of bald's ld.lld
//! personality, against ld.lld 23 on small inputs (LLDOPTS).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldopts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble_with(dir: &Path, triple: &str, extra: &[&str], name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .args(extra)
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_with(dir, "x86_64-linux-gnu", &[], name, source)
}

fn link(dir: &Path, args: &[&str]) -> Output {
    Command::new(driver(dir, "ld.lld")).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, args: &[&str]) {
    let out = link(dir, args);
    assert!(out.status.success(), "bald as ld.lld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Allocated section names in address order, with their addresses.
fn alloc_sections(image: &Path) -> Vec<(String, u64)> {
    let text = tool("llvm-readelf", &["-S", "-W"], image);
    let mut sections: Vec<(String, u64)> = text
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let rest = rest.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            (address != 0).then(|| (fields[0].to_string(), address))
        })
        .collect();
    sections.sort_by_key(|(_, address)| *address);
    sections
}

fn section_names(image: &Path) -> Vec<String> {
    tool("llvm-readelf", &["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let name = rest.split_once(']')?.1.split_whitespace().next()?;
            Some(name.to_string())
        })
        .collect()
}

/// Severity: wrong-output (a note LLD leaves to the final link).
/// Reference: LLD 23 adds `.note.package` only to final links: `ld.lld -r
/// --package-metadata='{}'` writes an object without it (it keeps
/// `.note.gnu.build-id` under `--build-id`). GNU ld 2.42 does keep it in
/// `-r`, so this is ld.lld-mode only.
/// Repro: `ld.lld -r t.o --package-metadata='{}' -o r.o` → LLD: no
/// `.note.package`; bald: `.note.package` (20 bytes).
/// Offender: `bald-layout-bin/src/lib.rs` (`package` note creation has no
/// relocatable check in ld.lld mode).
#[test]
fn lld_relocatable_link_writes_no_package_note() {
    let dir = scratch("pkgreloc");
    assemble(&dir, "t", ".globl _start\n_start: ret\n");
    linked(&dir, &["-r", "t.o", "--package-metadata={}", "-o", "r.o"]);
    let names = section_names(&dir.join("r.o"));
    assert!(!names.iter().any(|name| name == ".note.package"), "sections {names:?}");
}

/// Severity: wrong-output (duplicate tar members).
/// Reference: LLD's `--reproduce` writes each file once: `TarWriter::append`
/// skips a path it has already stored (`if (!files.insert(fullPath).second)
/// return;`). A file reached by two spellings (`-L. -lz` finds `./libz.a`,
/// and `libz.a` is also named directly) is one tar member.
/// Repro: `ld.lld t.o -L. -lz libz.a --reproduce=r.tar -o t; tar tf r.tar`
/// → LLD lists `r/<cwd>/libz.a` once; bald twice.
/// Offender: `bald-reproduce/src/lib.rs` `write` (deduplicates the raw
/// paths, `files.retain(... seen.insert(f.clone()))`, before they are
/// normalised to stored names).
#[test]
fn lld_reproduce_stores_a_file_once() {
    let dir = scratch("repro");
    assemble(&dir, "t", ".globl _start\n_start: ret\n");
    assemble(&dir, "m", ".globl m\nm: ret\n");
    let out = Command::new("ar").current_dir(&dir).args(["rc", "libz.a", "m.o"]).output().unwrap();
    assert!(out.status.success());
    linked(&dir, &["t.o", "-L.", "-lz", "libz.a", "--reproduce=r.tar", "-o", "t"]);
    let list = Command::new("tar").current_dir(&dir).args(["tf", "r.tar"]).output().unwrap();
    let list = String::from_utf8(list.stdout).unwrap();
    let copies = list.lines().filter(|line| line.ends_with("/libz.a")).count();
    assert_eq!(copies, 1, "tar members:\n{list}");
}

/// Severity: wrong-output (metadata: invented `STT_FILE` symbols).
/// Reference: LLD 23 copies an object's local symbols as they are and never
/// synthesizes an `STT_FILE`; an input without one (assembler output with no
/// `.file`) contributes its locals with no file symbol, and a hidden global
/// demoted to local joins its file's group. Synthesizing a `FILE` named
/// after the object (and an empty-named one before demoted symbols) is GNU
/// ld's rule (its `elf_link_input_bfd` / `elf_link_output_extsym`).
/// Repro: `printf '.globl _start\n_start: call loc\nloc: ret\n.globl h\n.hidden h\nh: ret\n' | llvm-mc ...;
/// ld.lld t.o -o t; readelf -s t` → LLD: no FILE symbol; bald: `FILE t.o`
/// and an empty-named `FILE`.
/// Offender: `bald-layout-assign-locals/src/lib.rs` (the `STT_FILE` record
/// built from `object.origin.file_names` regardless of personality) and the
/// demoted-symbol block's empty `STT_FILE`.
#[test]
fn lld_symtab_has_no_synthesized_file_symbols() {
    let dir = scratch("filesym");
    assemble(&dir, "t", ".globl _start\n_start: call loc\n ret\nloc: ret\n.globl h\n.hidden h\nh: ret\n");
    linked(&dir, &["t.o", "-o", "t"]);
    let symbols = tool("llvm-readelf", &["-s", "-W"], &dir.join("t"));
    let files: Vec<&str> = symbols.lines().filter(|line| line.contains(" FILE ")).collect();
    assert!(files.is_empty(), "FILE symbols in the output:\n{symbols}");
}

/// Severity: wrong-output (metadata: DT_RELACOUNT under `-z nocombreloc`).
/// Reference: LLD 23 sorts dynamic relocations and writes `DT_RELACOUNT`
/// only under `-z combreloc` (the default): its `RelocationSection` sorts
/// when `ctx.arg.zCombreloc`, and `DT_RELACOUNT` is added only `if
/// (ctx.arg.zCombreloc && numRelativeRelocs)`. With `-z nocombreloc` the
/// table keeps its order and has no count.
/// Repro: a `-shared` with one RELATIVE and three `R_X86_64_64` →
/// `ld.lld -shared -z nocombreloc t.o` → LLD: no RELACOUNT; bald: RELACOUNT 1.
/// Offender: `bald-output-dyn-tables/src/table.rs` (`DT_RELACOUNT` pushed
/// whenever `layout.relacount > 0`; `no_combreloc` is not consulted in
/// ld.lld mode).
#[test]
fn lld_nocombreloc_writes_no_relacount() {
    let dir = scratch("nocombreloc");
    assemble(&dir, "t", ".globl _start, g1\n_start: ret\ng1: ret\n.data\n.quad g1\n.quad .data\n");
    linked(&dir, &["-shared", "-z", "nocombreloc", "t.o", "-o", "t.so"]);
    let dynamic = tool("llvm-readelf", &["-d", "-W"], &dir.join("t.so"));
    assert!(!dynamic.contains("RELACOUNT"), "dynamic section:\n{dynamic}");
    linked(&dir, &["-shared", "t.o", "-o", "c.so"]);
    let dynamic = tool("llvm-readelf", &["-d", "-W"], &dir.join("c.so"));
    assert!(dynamic.contains("RELACOUNT"), "default -z combreloc keeps RELACOUNT:\n{dynamic}");
}

/// Severity: link failure on large inputs (relocation overflow LLD avoids).
/// Reference: LLD 23 (x86-64) ranks `.ltext` (SHF_X86_64_LARGE code) first,
/// before `.lrodata` and every small section (`getSectionRank`: large
/// sections are kept away from the small-model window), so `.rodata`,
/// `.text`, `.data` and `.bss` stay together and small-model code reaches
/// its data with 32-bit PC-relative relocations however large `.ltext`
/// grows. bald puts `.ltext` right after `.text`, between the small code
/// and the small read-only/writable data, so a large `.ltext` (> 2 GiB of
/// `-mcmodel=large` code) pushes `.rodata`/`.data` out of the reach of
/// `R_X86_64_PC32` from `.text`.
/// Repro: `.ltext`, `.text`, `.rodata`, `.data` inputs → `ld.lld t.o` →
/// LLD: `.ltext .lrodata .rodata .text ... .data .bss .ldata .lbss`; bald:
/// `.lrodata .text .ltext .rodata ... .data .bss .ldata .lbss` (also with
/// `-z noseparate-code`: `... .text .ltext .tdata ...`).
/// Offender: built-in ld.lld section order (`bald-layout-builtin-order`
/// `key`/`sort_lld`: `.ltext` takes the ordinary code rank).
#[test]
fn lld_large_text_is_placed_before_small_sections() {
    let dir = scratch("ltext");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: ret\n.section .ltext,\"axl\",@progbits\nret\n.section .rodata,\"a\"\n.quad 1\n\
         .data\n.quad 2\n.bss\n.zero 8\n",
    );
    for flags in [&[][..], &["-z", "noseparate-code"][..], &["-pie"][..]] {
        let mut args = vec!["t.o", "-o", "t"];
        args.extend_from_slice(flags);
        linked(&dir, &args);
        let sections = alloc_sections(&dir.join("t"));
        let at = |name: &str| sections.iter().find(|(n, _)| n == name).map(|(_, a)| *a).unwrap();
        let ltext = at(".ltext");
        for small in [".text", ".rodata", ".data", ".bss"] {
            assert!(ltext < at(small), "{flags:?}: .ltext not before {small}: {sections:?}");
        }
    }
}

/// Severity: wrong-output (option ignored; documented as unsupported).
/// Reference: LLD 23 implements `-z lrodata-after-bss`: `.lrodata` moves
/// from ahead of `.rodata` to after `.lbss` (`.bss .lbss .lrodata .ldata`),
/// keeping large read-only data out of the read-only/text window of a
/// non-PIE whose `.lrodata` exceeds 2 GiB. bald warns "-z
/// lrodata-after-bss ignored" and keeps `.lrodata` first.
/// Repro: `ld.lld -z lrodata-after-bss t.o` with `.lrodata`, `.lbss` →
/// LLD: `.lrodata` above `.lbss`; bald: `.lrodata` below `.text`.
/// Offender: `bald-args-values` `handle_z` (the keyword is accepted only to
/// warn); the built-in layout has no such placement.
#[test]
fn lld_lrodata_after_bss_moves_lrodata_after_lbss() {
    let dir = scratch("lrodata");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: ret\n.section .lrodata,\"al\"\n.quad 1\n.section .lbss,\"awl\",@nobits\n.zero 16\n\
         .bss\n.zero 8\n",
    );
    linked(&dir, &["-z", "lrodata-after-bss", "t.o", "-o", "t"]);
    let sections = alloc_sections(&dir.join("t"));
    let at = |name: &str| sections.iter().find(|(n, _)| n == name).map(|(_, a)| *a).unwrap();
    assert!(at(".lrodata") > at(".lbss"), "sections {sections:?}");
}

/// Severity: wrong-output (merged across inputs `--unique` keeps apart).
/// Reference: LLD's `--unique` gives every orphan input section its own
/// output section, mergeable ones included, so two `.rodata.str1.1` inputs
/// holding the same string become two `.rodata` output sections of 2 bytes
/// each (nothing is deduplicated between them).
/// Repro: two `.rodata.str1.1` inputs (`unique,1` / `unique,2`) each with
/// `"a"` → `ld.lld --unique t.o` → LLD: two `.rodata`; bald: one.
/// Offender: `--unique` placement (`bald-layout-bin` orphan binning) folds
/// mergeable inputs into one merged output before making them unique.
#[test]
fn lld_unique_keeps_mergeable_inputs_apart() {
    let dir = scratch("unique");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1,unique,1\n.asciz \"a\"\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1,unique,2\n.asciz \"a\"\n",
    );
    linked(&dir, &["--unique", "t.o", "-o", "t"]);
    let names = section_names(&dir.join("t"));
    let count = names.iter().filter(|name| name.as_str() == ".rodata").count();
    assert_eq!(count, 2, "sections {names:?}");
}

/// Severity: wrong-output (GOT slot and load LLD rewrites away).
/// Reference: LLD 23 (LoongArch) rewrites an adjacent `pcalau12i` +
/// `ld.d` pair (`R_LARCH_GOT_PC_HI20` + `R_LARCH_GOT_PC_LO12`) against a
/// non-preemptible, non-IFUNC symbol to `pcalau12i` + `addi.d` (PC-relative
/// address, no GOT load) whether or not the pair carries `R_LARCH_RELAX`
/// and also under `--no-relax`; only shrinking to `pcaddi` needs RELAX
/// markers and relaxation.
/// Repro: `pcalau12i $a0, %got_pc_hi20(f); ld.d $a0, $a0, %got_pc_lo12(f)`
/// (llvm-mc `-mattr=-relax`), `ld.lld t.o` (and `-mattr=+relax` with
/// `--no-relax`) → LLD: `pcalau12i; addi.d`; bald: `pcalau12i; ld.d` from
/// a GOT slot.
/// Offender: `bald-reloc-scan-loongarch64/src/lib.rs` `relaxable_pair` /
/// `relaxable_got_load` (requires RELAX markers; the rewrite is tied to
/// relaxation).
#[test]
fn lld_loongarch_got_pair_becomes_pc_relative_without_relaxation() {
    let dir = scratch("larchgot");
    let source = ".globl _start\n_start: pcalau12i $a0, %got_pc_hi20(f)\n ld.d $a0, $a0, %got_pc_lo12(f)\n\
                  la.got $a1, f\n ret\n.globl f\nf: ret\n";
    assemble_with(&dir, "loongarch64-linux-gnu", &["-mattr=-relax"], "n", source);
    assemble_with(&dir, "loongarch64-linux-gnu", &["-mattr=+relax"], "r", source);
    for (input, flags) in [("n.o", &[][..]), ("r.o", &["--no-relax"][..])] {
        let mut args = vec![input, "-o", "t"];
        args.extend_from_slice(flags);
        linked(&dir, &args);
        let text = tool("llvm-objdump", &["-d", "--no-show-raw-insn"], &dir.join("t"));
        assert!(!text.contains("ld.d"), "{input} {flags:?}: GOT load kept:\n{text}");
    }
}

/// Symbol names in address order.
fn symbols_by_address(image: &Path) -> Vec<String> {
    let text = tool("nm", &["-n"], image);
    text.lines().filter_map(|line| line.split_whitespace().nth(2).map(str::to_string)).collect()
}

/// Severity: wrong-output (ordering file overridden by `--shuffle-sections`).
/// Reference: LLD 23 applies `--shuffle-sections` to the input-section list
/// first (`shuffleSections` permutes `ctx.inputSections`, `-1` reverses the
/// matches), and only then sorts each output section by the
/// `--symbol-ordering-file` / `--call-graph-ordering-file` priorities
/// (`sortSection`, a stable sort), so the ordered sections still come first,
/// in file order, and only the rest is disturbed.
/// Repro: `.text.f0`..`.text.f5`, order file `f5\nf2\n`, `ld.lld
/// --shuffle-sections='.text*=-1' --symbol-ordering-file=o t.o` → LLD:
/// `f5 f2 f4 f3 f1 f0 _start`; bald: `f4 f3 f1 f0 _start f2 f5` (the ordered
/// sections were reversed with the others). Same with a call-graph file.
/// Offender: `bald-layout-bin-ordering/src/lib.rs` (`--shuffle-sections` /
/// `--reverse-sections` pass permutes sections already placed by the
/// ordering file).
#[test]
fn lld_shuffle_sections_keeps_ordering_file_priorities() {
    let dir = scratch("shuffleorder");
    let mut source = String::from(".globl _start\n.section .text._start,\"ax\"\n_start: ret\n");
    for i in 0..6 {
        source.push_str(&format!(".section .text.f{i},\"ax\"\n.globl f{i}\nf{i}: ret\n"));
    }
    assemble(&dir, "t", &source);
    std::fs::write(dir.join("o"), "f5\nf2\n").unwrap();
    std::fs::write(dir.join("cg"), "f1 f3 10\n").unwrap();
    for (flags, first) in
        [(&["--symbol-ordering-file=o"][..], ["f5", "f2"]), (&["--call-graph-ordering-file=cg"][..], ["f1", "f3"])]
    {
        let mut args = vec!["t.o", "--shuffle-sections=.text*=-1", "-o", "t"];
        args.extend_from_slice(flags);
        linked(&dir, &args);
        let order = symbols_by_address(&dir.join("t"));
        assert_eq!(order[..2], first, "{flags:?}: order {order:?}");
    }
}

/// Severity: wrong-output (report format).
/// Reference: LLD 23 prints its `--print-gc-sections`, `--print-icf-sections`
/// and `-y`/`--trace-symbol` lines with `message()`, without a tool-name
/// prefix, and names sections as `file:(section)`:
/// `removing unused section t.o:(.text.dead)`, `selected section
/// t.o:(.text.a)`, `t.o: definition of _start`. The `ld: ` prefix and the
/// `'.text.dead' in file 't.o'` quoting are GNU ld's (`_bfd_error_handler`).
/// Repro: `ld.lld --gc-sections --print-gc-sections t.o` → LLD
/// `removing unused section t.o:(.text.dead)`; bald `bald: removing unused
/// section '.text.dead' in file 't.o'` (and `bald: selected section ...`,
/// `bald: t.o: definition of _start`).
/// Offender: `bald-gc-state/src/report.rs` `collected_sections`,
/// `bald-elf-finish-resolution/src/post_resolution.rs` (ICF report),
/// `bald-elf-reports/src/symbol_trace.rs` `visit` (GNU format in both
/// personalities).
#[test]
fn lld_report_lines_use_lld_format() {
    let dir = scratch("reportfmt");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: call a\n call b\n ret\n.section .text.dead,\"ax\"\nret\n\
         .section .text.a,\"ax\"\n.globl a\na: mov $1, %eax\n ret\n.section .text.b,\"ax\"\n.globl b\nb: mov $1, %eax\n ret\n",
    );
    let out = link(&dir, &["t.o", "--gc-sections", "--print-gc-sections", "-o", "t"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.lines().any(|line| line == "removing unused section t.o:(.text.dead)"), "gc report:\n{text}");
    let out = link(&dir, &["t.o", "--icf=all", "--print-icf-sections", "-o", "t"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.lines().any(|line| line == "selected section t.o:(.text.a)"), "icf report:\n{text}");
    let out = link(&dir, &["t.o", "-y", "_start", "-o", "t"]);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.lines().any(|line| line == "t.o: definition of _start"), "-y trace:\n{text}");
}

/// Severity: wrong-output (trace lines missing).
/// Reference: LLD 23's `-y`/`--trace-symbol` reports every event on a
/// traced symbol as it happens: an archive symbol entered as lazy prints
/// `lib.a(m.o): lazy definition of bar` even when a later reference
/// extracts the member (then `reference to bar` and `definition of bar`
/// follow), and a `-u foo` placeholder prints `<internal>: reference to
/// foo`.
/// Repro: `t.o` (`_start`), `lib.a` with `m.o` (`bar`) then `f.o` (`foo`
/// calls `bar`): `ld.lld t.o lib.a -u foo -y bar` → LLD prints
/// `lib.a(m.o): lazy definition of bar` first; bald omits it. `-y foo` →
/// LLD `<internal>: reference to foo`; bald omits it.
/// Offender: `bald-elf-reports/src/symbol_trace.rs` `visit` (lazy lines
/// only for members that stay unextracted; `<internal>` only for those).
#[test]
fn lld_trace_symbol_reports_lazy_and_command_line_references() {
    let dir = scratch("tracelazy");
    assemble(&dir, "t", ".globl _start\n_start: ret\n");
    assemble(&dir, "f", ".globl foo\nfoo: call bar\n ret\n");
    assemble(&dir, "m", ".globl bar\nbar: ret\n");
    let out = Command::new("ar").current_dir(&dir).args(["rc", "lib.a", "m.o", "f.o"]).output().unwrap();
    assert!(out.status.success());
    let out = link(&dir, &["t.o", "lib.a", "-u", "foo", "-y", "bar", "-o", "t"]);
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("lib.a(m.o): lazy definition of bar"), "-y bar:\n{text}");
    let out = link(&dir, &["t.o", "lib.a", "-u", "foo", "-y", "foo", "-o", "t"]);
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("<internal>: reference to foo"), "-y foo:\n{text}");
}

/// Severity: wrong-output (option ignored under a linker script).
/// Reference: LLD 23 applies `--shuffle-sections` with a `SECTIONS` script
/// too: each input-section description takes its matches in the shuffled
/// (`-1`: reversed) order, so `.text : { *(.text._start) *(.text.f*) }`
/// with `--shuffle-sections='*=-1'` places `_start f5 f4 f3 f2 f1 f0`.
/// Repro: that script, `ld.lld -T s.t --shuffle-sections='*=-1' t.o` →
/// LLD `_start f5 ... f0`; bald warns "the script's order governs, leaving
/// it alone" and keeps `_start f0 ... f5`.
/// Offender: `bald-layout-bin-ordering/src/lib.rs` (the `scripted` branch
/// of the `--reverse-sections`/`--shuffle-sections` pass).
#[test]
fn lld_shuffle_sections_applies_under_a_script() {
    let dir = scratch("shufflescript");
    let mut source = String::from(".globl _start\n.section .text._start,\"ax\"\n_start: ret\n");
    for i in 0..6 {
        source.push_str(&format!(".section .text.f{i},\"ax\"\n.globl f{i}\nf{i}: ret\n"));
    }
    assemble(&dir, "t", &source);
    std::fs::write(dir.join("s.t"), "SECTIONS { .text : { *(.text._start) *(.text.f*) } }\n").unwrap();
    linked(&dir, &["-T", "s.t", "--shuffle-sections=*=-1", "t.o", "-o", "t"]);
    let order = symbols_by_address(&dir.join("t"));
    assert_eq!(order, ["_start", "f5", "f4", "f3", "f2", "f1", "f0"], "order {order:?}");
}

/// Severity: wrong-output (RELRO data placed before the code, in the
/// headers' segment, which becomes writable).
/// Reference: LLD 23 keeps its usual order when an input brings a NOBITS
/// RELRO section (`.bss.rel.ro`): `.rodata`, `.text`, then the RELRO run
/// `.data.rel.ro .bss.rel.ro .relro_padding`, then `.data`; the ELF and
/// program headers stay in the first, read-only LOAD.
/// Repro: `.rodata`, `.data.rel.ro`, `.bss.rel.ro` (`@nobits`), `.data`
/// inputs → `ld.lld t.o` → bald places `.data.rel.ro .bss.rel.ro` first, in
/// an RW LOAD at the image base that also maps the headers, ahead of
/// `.text` (also with `-pie`/`-shared`).
/// The same happens to a writable-executable input (`.wx`, `"awx"`): LLD
/// places it after `.text`, before `.data`; bald puts it ahead of `.text`.
/// Offender: `bald-layout-builtin-order/src/lib.rs` `sort_lld` (the
/// RELRO-tail branch keys the RELRO group with rank `30`, and the WAX
/// branch sets `key.0 = 27`, while every other section's key is
/// `small_rank`'s `rank * 4`, so both sort ahead of the code).
#[test]
fn lld_nobits_relro_input_keeps_relro_after_text() {
    let dir = scratch("bssrelro");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 4\n.section .data.rel.ro,\"aw\"\n.quad 6\n\
         .section .bss.rel.ro,\"aw\",@nobits\n.zero 8\n.data\n.quad 1\n",
    );
    for flags in [&[][..], &["-pie"][..]] {
        let mut args = vec!["t.o", "-o", "t"];
        args.extend_from_slice(flags);
        linked(&dir, &args);
        let sections = alloc_sections(&dir.join("t"));
        let at = |name: &str| sections.iter().find(|(n, _)| n == name).map(|(_, a)| *a).unwrap();
        assert!(at(".text") < at(".data.rel.ro"), "{flags:?}: RELRO before code: {sections:?}");
        let headers = tool("llvm-readelf", &["-l", "-W"], &dir.join("t"));
        let first = headers.lines().find(|line| line.trim_start().starts_with("LOAD")).unwrap();
        assert!(!first.contains("RW"), "{flags:?}: first LOAD is writable: {first}");
    }
    assemble(&dir, "w", ".globl _start\n_start: ret\n.section .wx,\"awx\"\n.quad 6\n.data\n.quad 1\n");
    linked(&dir, &["w.o", "-o", "w"]);
    let sections = alloc_sections(&dir.join("w"));
    let at = |name: &str| sections.iter().find(|(n, _)| n == name).map(|(_, a)| *a).unwrap();
    assert!(at(".text") < at(".wx"), "writable code before .text: {sections:?}");
}

/// Severity: wrong-output (code moved between hot/cold output sections).
/// Reference: LLD 23 folds identical sections only within one output
/// section. Under `-z keep-text-section-prefix`, `.text.hot.a`, `.text.b`
/// and `.text.unlikely.c` go to `.text.hot`, `.text` and `.text.unlikely`,
/// so `--icf=all` keeps all three (without the option they share `.text`
/// and fold).
/// Repro: three identical functions in those sections, `ld.lld --icf=all
/// -z keep-text-section-prefix t.o` → LLD: `a`, `b`, `c` at three addresses;
/// bald folds `b` and `c` into `a` (in `.text.hot`).
/// Offender: `bald-icf/src/lib.rs` (`separate_outputs` runs only with a
/// script; the built-in layout's `-z keep-text-section-prefix` outputs are
/// not told apart).
#[test]
fn lld_icf_keeps_text_prefix_outputs_apart() {
    let dir = scratch("icfprefix");
    assemble(
        &dir,
        "t",
        ".globl _start\n_start: ret\n.section .text.hot.a,\"ax\"\n.globl a\na: mov $1, %eax\n ret\n\
         .section .text.b,\"ax\"\n.globl b\nb: mov $1, %eax\n ret\n\
         .section .text.unlikely.c,\"ax\"\n.globl c\nc: mov $1, %eax\n ret\n",
    );
    linked(&dir, &["--icf=all", "-z", "keep-text-section-prefix", "t.o", "-o", "t"]);
    let names = section_names(&dir.join("t"));
    for output in [".text.hot", ".text", ".text.unlikely"] {
        assert!(names.iter().any(|name| name == output), "no {output}: {names:?}");
    }
    let symbols = symbols_by_address(&dir.join("t"));
    for name in ["a", "b", "c"] {
        assert!(symbols.iter().any(|symbol| symbol == name), "{name} was folded away: {symbols:?}");
    }
}

/// Severity: wrong-output (TLS IE kept where LLD rewrites it to LE).
/// Reference: LLD 23 (LoongArch) rewrites an executable's
/// `pcalau12i`+`ld.d` initial-exec pair (`R_LARCH_TLS_IE_PC_HI20` /
/// `_LO12`) against a local-exec-able thread-local to `lu12i.w`/`ori` (or
/// `nop`+`ori`) in every case, `--no-relax` included: the TLS rewrite is
/// not a relaxation LLD lets `--no-relax` turn off.
/// Repro: `la.tls.ie $a0, tv` (llvm-mc `-mattr=+relax`), `ld.lld --no-relax
/// t.o` → LLD `nop; ori $a0, $zero, 0`; bald `pcalau12i; ld.d` from a GOT
/// slot (without `--no-relax` bald rewrites it like LLD).
/// Offender: `bald-output-apply-loongarch64/src/lib.rs` (the
/// `R_LARCH_TLS_IE_PC_HI20` rewrite arm requires `layout.x86_relax`).
#[test]
fn lld_loongarch_tls_ie_becomes_le_under_no_relax() {
    let dir = scratch("larchie");
    let source =
        ".globl _start\n_start:\n la.tls.ie $a0, tv\n ret\n.section .tbss,\"awT\",@nobits\n.globl tv\ntv: .zero 8\n";
    assemble_with(&dir, "loongarch64-linux-gnu", &["-mattr=+relax"], "t", source);
    linked(&dir, &["--no-relax", "t.o", "-o", "t"]);
    let text = tool("llvm-objdump", &["-d", "--no-show-raw-insn"], &dir.join("t"));
    assert!(!text.contains("ld.d"), "IE GOT load kept under --no-relax:\n{text}");
}

/// Keeping hot/cold outputs must still fold clones within each output,
/// and disabling the option must preserve ordinary cross-prefix folding.
#[test]
fn lld_icf_text_prefixes_fold_only_within_their_output() {
    let dir = scratch("icfprefixgroups");
    let groups =
        [".text", ".text.hot", ".text.unknown", ".text.unlikely", ".text.startup", ".text.exit", ".text.split"];
    let mut source = String::from(".globl _start\n_start: ret\n");
    for (group, prefix) in groups.iter().enumerate() {
        for clone in 0..2 {
            source.push_str(&format!(
                ".section {prefix}.g{group}c{clone},\"ax\"\n.globl g{group}c{clone}\ng{group}c{clone}: mov $42, %eax\nret\n"
            ));
        }
    }
    assemble(&dir, "t", &source);
    for (keep, expected) in [(false, 1), (true, groups.len())] {
        let mut args = vec!["--icf=all", "t.o", "-o", "t"];
        if keep {
            args.extend_from_slice(&["-z", "keep-text-section-prefix"]);
        }
        linked(&dir, &args);
        let symbols = symbols_by_address(&dir.join("t"));
        let survivors: Vec<_> = symbols.iter().filter(|name| name.starts_with('g')).collect();
        assert_eq!(survivors.len(), expected, "keep={keep}: {survivors:?}");
        if keep {
            for group in 0..groups.len() {
                assert!(survivors.iter().any(|name| *name == &format!("g{group}c0")), "{survivors:?}");
            }
        }
    }
}

#[test]
fn lld_loongarch_ie_rewrite_preserves_shared_library_accesses() {
    let dir = scratch("larchie-modes");
    let source = ".globl _start\n_start: la.tls.ie $a0, tv\nret\n\
                  .section .tbss,\"awT\",@nobits\n.globl tv\ntv: .zero 8\n";
    for markers in ["+relax", "-relax"] {
        assemble_with(&dir, "loongarch64-linux-gnu", &[&format!("-mattr={markers}")], "t", source);
        for mode in ["-pie", "-no-pie", "-shared"] {
            linked(&dir, &[mode, "--no-relax", "t.o", "-o", "t"]);
            let text = tool("llvm-objdump", &["-d", "--no-show-raw-insn"], &dir.join("t"));
            assert_eq!(text.contains("ld.d"), mode == "-shared", "{markers} {mode}:\n{text}");
        }
    }
}
