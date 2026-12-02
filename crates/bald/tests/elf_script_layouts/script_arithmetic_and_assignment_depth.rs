//! Script arithmetic at the top of the address space, deep and branching
//! assignment graphs and many script sections, in both personalities against
//! GNU ld 2.44 and LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHF_ALLOC, SHT_NOBITS};
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

const SHT_PROGBITS: u32 = 1;
const SHF_WRITE: u64 = 1;
const SECTIONS: &str = " SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }";

fn links() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    Some(AsmLinks::new())
}

/// Each reference linker with the bald personality that follows it.
fn pairs(t: &AsmLinks) -> [(PathBuf, PathBuf); 2] {
    [(gnu_ld(), t.bald("ld.bfd")), (reference_lld_path(Flavor::LdLld), t.bald("ld.lld"))]
}

fn run(t: &AsmLinks, linker: &Path, args: &[&str], cache: &str, seconds: u64) -> Output {
    t.run_within(linker, args, cache.as_ref(), Duration::from_secs(seconds))
}

fn succeeded(output: &Output, what: impl std::fmt::Display) {
    assert!(output.status.success(), "{what}:\n{}", String::from_utf8_lossy(&output.stderr));
}

/// `linker -T script.ld entry.o -o out <extra>`.
fn link(t: &AsmLinks, linker: &Path, extra: &[&str], seconds: u64) -> Output {
    run(t, linker, &[&["-T", "script.ld", "entry.o", "-o", "out"], extra].concat(), "0", seconds)
}

fn link_ok(t: &AsmLinks, linker: &Path, extra: &[&str]) {
    succeeded(&link(t, linker, extra, 30), format!("{} {extra:?}", linker.display()));
}

fn relative(t: &AsmLinks) -> bool {
    t.readelf("-rW").contains("RELATIVE")
}

/// `out` has a LOAD at `address` (virtual and physical) with these sizes.
fn assert_load(t: &AsmLinks, linker: &Path, address: u64, filesz: u64, memsz: u64) {
    let headers = t.readelf("-lW");
    let want =
        [format!("{address:#018x}"), format!("{address:#018x}"), format!("{filesz:#08x}"), format!("{memsz:#08x}")];
    let found = headers.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() > 5 && fields[0] == "LOAD" && fields[2..6] == want
    });
    assert!(found, "{}: {want:?}\n{headers}", linker.display());
}

/// The assignments `a<n> = <expr>;` of a script, in script order, then the
/// rest of it.
struct Graph {
    assignments: Vec<(usize, String)>,
    rest: String,
}

impl Graph {
    fn write(&self, t: &AsmLinks, assignments: &[(usize, String)]) {
        let text: String = assignments.iter().map(|(n, expr)| format!("a{n} = {expr};")).collect();
        t.write("script.ld", &(text + &self.rest));
    }

    /// Whether the reference `linker` makes a PIE of `objects` with a RELATIVE
    /// relocation, then the script as written again. The reference solvers
    /// have bounded forward-assignment passes; these graphs are acyclic, so
    /// each dependency goes before its user.
    fn reference_relative(&self, t: &AsmLinks, linker: &Path, objects: &[&str]) -> bool {
        let mut ordered = self.assignments.clone();
        ordered.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
        self.write(t, &ordered);
        link_ok(t, linker, &[&["-pie"], objects].concat());
        let relative = relative(t);
        self.write(t, &self.assignments);
        relative
    }
}

#[test]
fn data_segment_align_with_any_page_sizes_matches_the_references() {
    let Some(t) = links() else { return };
    for (maxpage, common) in [(3, 3), (24, 12), (6000, 4096), (4096, 4096)] {
        for dot in [0x10003, 0x10013] {
            for relro in [false, true] {
                let tail = if relro { ". = DATA_SEGMENT_RELRO_END(0,.); . = DATA_SEGMENT_END(.);" } else { "" };
                t.write(
                    "script.ld",
                    &format!(
                        "SECTIONS {{ . = {dot}; . = DATA_SEGMENT_ALIGN({maxpage},{common}); value = .; \
                         .text : {{ *(.text) }} .data : {{ *(.data) }} {tail} }}"
                    ),
                );
                let flags: &[&str] = if relro { &[] } else { &["-z", "norelro"] };
                for (reference, candidate) in pairs(&t) {
                    link_ok(&t, &reference, flags);
                    let expected = t.symbol_value("value");
                    link_ok(&t, &candidate, flags);
                    let case = format!("{maxpage} {common} {dot:#x} {} relro={relro}", candidate.display());
                    assert_eq!(t.symbol_value("value"), expected, "{case}");
                }
            }
        }
    }
}

#[test]
fn location_counter_moved_backwards_inside_a_section_follows_the_references() {
    let Some(t) = links() else { return };
    for body in ["*(.text) . = . - 2;", "BYTE(1); . = 0;"] {
        t.write("script.ld", &format!("SECTIONS {{ .text 0x10000 : {{ {body} }} .data : {{ *(.data) }} }}"));
        for (reference, candidate) in pairs(&t) {
            let expected = link(&t, &reference, &[], 30);
            let actual = link(&t, &candidate, &[], 30);
            let case = format!("{body} {}", candidate.display());
            assert_eq!(actual.status.success(), expected.status.success(), "{case}");
            if expected.status.success() {
                assert_eq!(t.symbol_value("_start"), 0x10000, "{case}");
            } else {
                assert!(String::from_utf8_lossy(&actual.stderr).contains("backward"), "{case}");
            }
        }
    }
}

#[test]
fn noload_section_at_the_top_of_the_address_space_gets_a_load() {
    let Some(t) = links() else { return };
    t.write(
        "script.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .bss 0xfffffffffffffff0 (NOLOAD) : { . += 8; } /DISCARD/ : { *(.data) } }",
    );
    for linker in t.gnu_lld_and_bald() {
        link_ok(&t, &linker, &[]);
        let image = Image::read(&t.path("out"));
        let bss = image.expect(".bss");
        assert_eq!((bss.kind, bss.addr, bss.size), (SHT_NOBITS, 0xffff_ffff_ffff_fff0, 8), "{}", linker.display());
        assert_load(&t, &linker, 0xffff_ffff_ffff_fff0, 0, 8);
    }
}

#[test]
fn phdrs_load_at_the_top_of_the_address_space() {
    let Some(t) = links() else { return };
    for address in [0xffff_ffff_ffff_fff0_u64, 0xffff_ffff_ffff_e000] {
        t.write(
            "script.ld",
            &format!("PHDRS {{ text PT_LOAD; }} SECTIONS {{ .text {address:#x} : {{ *(.text) }} :text /DISCARD/ : {{ *(.data) }} }}"),
        );
        for linker in t.gnu_lld_and_bald() {
            link_ok(&t, &linker, &[]);
            assert_load(&t, &linker, address, 1, 1);
        }
    }
}

#[test]
fn lld_rejects_an_output_section_alignment_that_is_not_a_power_of_two() {
    let Some(t) = links() else { return };
    for alignment in [3, 24, u64::MAX] {
        t.write(
            "script.ld",
            &format!("SECTIONS {{ .text 0x10000 : ALIGN({alignment}) {{ *(.text) }} .data : {{ *(.data) }} }}"),
        );
        for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
            let output = link(&t, &linker, &[], 30);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{alignment} {}", linker.display());
            assert!(stderr.contains("power of 2") || stderr.contains("power of two"), "{stderr}");
        }
    }
    t.write("script.ld", "SECTIONS { .text 0x10000 : ALIGN(3) { *(.text) } .data : { *(.data) } }");
    link_ok(&t, &t.bald("ld.bfd"), &[]);
}

#[test]
fn long_forward_assignment_chains_settle_like_the_references() {
    let Some(t) = links() else { return };
    t.obj("ptr", ".data\n.globl ptr\nptr: .quad a0\n");
    let count = 2000;
    let chain = |seed: &str, plus: &str, reversed: bool| {
        let mut assignments: Vec<(usize, String)> = (0..count).map(|n| (n, format!("a{}{plus}", n + 1))).collect();
        assignments.push((count, seed.to_owned()));
        if reversed {
            assignments.reverse();
        }
        Graph { assignments, rest: SECTIONS.to_owned() }
    };
    // Fixed and section-relative seeds; nonzero arithmetic chains must settle
    // too, rather than trading a stack overflow for the eight-pass diagnostic.
    for (seed, plus, reversed, offset) in
        [("0", "", false, 0), ("_start", "", true, 0), ("7", " + 1", false, count), ("_start", " + 1", false, count)]
    {
        let graph = chain(seed, plus, reversed);
        for (reference, candidate) in pairs(&t) {
            let expected_relative = graph.reference_relative(&t, &reference, &["ptr.o"]);
            link_ok(&t, &candidate, &["-pie", "ptr.o"]);
            let base = match seed {
                "_start" => t.symbol_value("_start"),
                seed => seed.parse().unwrap(),
            };
            let case = format!("{seed}{plus} {}", candidate.display());
            assert_eq!(t.symbol_value("a0"), base + offset as u64, "{case}");
            assert_eq!(relative(&t), expected_relative, "{case}");
        }
    }
    let definitions: Vec<String> =
        (0..count).map(|n| format!("--defsym=a{n}=a{}+1", n + 1)).chain([format!("--defsym=a{count}=7")]).collect();
    let args: Vec<&str> = ["entry.o", "-o", "out"].into_iter().chain(definitions.iter().map(String::as_str)).collect();
    succeeded(&run(&t, &t.bald("ld.bfd"), &args, "0", 30), "--defsym chain");
    assert_eq!(t.symbol_value("a0"), count as u64 + 7);
}

/// Shared descendants must stay linear and keep movability even when the
/// absolute and section-relative seeds have the same value.
#[test]
fn shared_assignment_operands_stay_linear_and_keep_movability() {
    let Some(t) = links() else { return };
    t.obj("ptr", ".data\n.globl ptr\nptr: .quad a0\n");
    for count in [32, 256, 2048] {
        for seed in ["0x10000", "_start"] {
            let mut assignments: Vec<(usize, String)> =
                (0..count).map(|n| (n, format!("a{m} + (a{m} - a{m})", m = n + 1))).collect();
            assignments.push((count, seed.to_owned()));
            let rest = format!("PROVIDE(unused = missing / 0); chosen = 1 ? a0 : missing;{SECTIONS}");
            let graph = Graph { assignments, rest };
            for (reference, candidate) in pairs(&t) {
                let expected_relative = graph.reference_relative(&t, &reference, &["ptr.o"]);
                succeeded(&link(&t, &candidate, &["-pie", "ptr.o"], 15), candidate.display());
                let case = format!("{count} {seed} {}", candidate.display());
                assert_eq!(t.symbol_value("a0"), 0x10000, "{case}");
                assert_eq!(t.symbol_value("chosen"), 0x10000, "{case}");
                assert_eq!(relative(&t), expected_relative, "{case}");
            }
        }
    }
    // Both references accept this converged zero-valued cycle: check bounded
    // termination rather than a rejection policy.
    t.write("script.ld", "a0 = a1; a1 = a0; SECTIONS { .text : { *(.text) } }");
    for linker in t.gnu_lld_and_bald() {
        if link(&t, &linker, &["ptr.o"], 15).status.success() {
            assert_eq!(t.symbol_value("a0"), 0, "{}", linker.display());
        }
    }
}

#[test]
fn partial_link_seed_changes_provenance_without_changing_value() {
    let Some(t) = links() else { return };
    t.obj("ptr", ".data\n.globl ptr\nptr: .quad a0\n");
    let mut assignments: Vec<(usize, String)> =
        (0..64).map(|n| (n, format!("a{m} + (a{m} - a{m})", m = n + 1))).collect();
    assignments.push((64, "seed".to_owned()));
    let rest =
        " SECTIONS { .seedtext 0x10000 : { *(.seedtext) } .text 0x20000 : { *(.text) } .data 0x21000 : { *(.data) } }";
    let graph = Graph { assignments, rest: rest.to_owned() };
    for (reference, candidate) in pairs(&t) {
        let cache = t.path(&format!("{}-graph-cache", candidate.file_name().unwrap().display()));
        let cache = cache.to_str().unwrap();
        for movable in [false, true, false] {
            let seed = if movable { ".section .seedtext,\"ax\",@progbits\nseed: ret\n" } else { ".set seed,0x10000\n" };
            t.obj("seed", &format!(".globl seed\n{seed}"));
            succeeded(&run(&t, &candidate, &["-r", "seed.o", "-o", "partial.o"], "0", 30), "-r");
            let expected_relative = graph.reference_relative(&t, &reference, &["partial.o", "ptr.o"]);
            let args = ["-T", "script.ld", "entry.o", "-o", "out", "-pie", "--incremental", "partial.o", "ptr.o"];
            let case = format!("movable={movable} {}", candidate.display());
            succeeded(&run(&t, &candidate, &args, cache, 30), &case);
            let warm = std::fs::read(t.path("out")).unwrap();
            assert_eq!(t.symbol_value("a0"), 0x10000, "{case}");
            assert_eq!(relative(&t), expected_relative, "{case}");
            succeeded(&run(&t, &candidate, &args, "0", 30), &case);
            assert!(warm == std::fs::read(t.path("out")).unwrap(), "{case}: warm output differs from fresh");
        }
    }
}

#[test]
fn discarded_dynamic_section_keeps_symbolic_relocations() {
    let Some(t) = links() else { return };
    t.obj("pointer", ".data\n.globl foo,ptr\nfoo: .quad 42\nptr: .quad foo\n");
    t.write("script.ld", "SECTIONS { .data : { *(.data) } /DISCARD/ : { *(.dynamic) } }");
    for linker in [t.bald("ld.bfd"), t.bald("ld.lld")] {
        let output = run(&t, &linker, &["-shared", "-T", "script.ld", "pointer.o", "-o", "out"], "0", 30);
        succeeded(&output, linker.display());
        let relocations = t.readelf("-rW");
        assert!(!relocations.contains("RELATIVE"), "{relocations}");
        assert!(relocations.contains("R_X86_64_64"), "{relocations}");
        // RELA's addend is in the relocation, not the unused pointer bytes.
        assert!(relocations.contains(" foo + 0"), "{relocations}");
        assert!(relocations.contains(&format!("{:016x}", t.symbol_value("ptr"))), "{relocations}");
        let image = Image::read(&t.path("out"));
        assert_eq!(image.contents(image.expect(".data"))[..8], 42u64.to_le_bytes());
    }
}

#[test]
fn a_thousand_script_data_sections_keep_their_flags() {
    let Some(t) = links() else { return };
    let sections: String = (0..1000).map(|n| format!(".s{n} : {{ QUAD({n}); }} ")).collect();
    t.write(
        "script.ld",
        &format!("SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} {sections}.data : {{ *(.data) }} .after : {{ QUAD(1); }} }}"),
    );
    for (linker, after) in [(t.bald("ld.bfd"), SHF_ALLOC), (t.bald("ld.lld"), SHF_ALLOC | SHF_WRITE)] {
        succeeded(&link(&t, &linker, &[], 10), linker.display());
        let image = Image::read(&t.path("out"));
        let last = image.expect(".s999");
        assert_eq!((last.kind, last.flags), (SHT_PROGBITS, SHF_ALLOC), "{}", linker.display());
        assert_eq!(image.expect(".after").flags, after, "{}", linker.display());
    }
}
