#![cfg(target_os = "linux")]
//! `NEXT`, `ASSERT`, `BLOCK`, region functions, `DATA_SEGMENT_END` spellings
//! and numeral forms in scripts and `--defsym`, against GNU ld 2.44 and LLD:
//! each is accepted or refused as the reference does, and a retained link
//! (through a response file) across an edit, a repeat and a restore matches
//! a fresh one and the reference's symbol, payload and exit status.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

/// `chosen`'s value and section (`ABS` when absolute), the `.probe` payload
/// and the exit status of running the image.
type Observation = (u64, String, Vec<u8>, Option<i32>);

struct Case<'a> {
    family: &'a str,
    expression: &'a str,
    lld: bool,
    inside: bool,
    defsym: bool,
}

fn observe(t: &AsmLinks, output: &str) -> Observation {
    let image = Image::read(&t.path(output));
    let record = image.symbol_record("chosen");
    let probe = if image.has(".probe") { image.contents(image.expect(".probe")).to_vec() } else { Vec::new() };
    let exit = Command::new(t.path(output)).output().unwrap().status.code();
    (record.value, image.section_name(record.shndx).to_owned(), probe, exit)
}

/// `argument` quoted for a response file when it holds more than plain
/// path characters.
fn quoted(argument: &str) -> String {
    if argument.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c)) {
        argument.to_owned()
    } else {
        format!("'{argument}'")
    }
}

/// Whether the reference accepts `case`.
fn accepted(case: &Case) -> bool {
    let Case { family, expression, lld, .. } = *case;
    !match family {
        "assert" => expression == "ASSERT(0,\"bad\")" || !lld && expression == "ASSERT(anchor,\"ok\")",
        "grammar" => {
            matches!(expression, "org(R)" | "len(R)")
                || lld && (expression.contains("NEXT") || expression.contains("BLOCK"))
        }
        "numeric" => lld && matches!(expression, "ffx" | "FFX"),
        "end-syntax" => lld && !matches!(expression, "DATA_SEGMENT_END(.)" | "DATA_SEGMENT_END( /*comment*/ . )"),
        _ => false,
    }
}

fn script(case: &Case, vma: u64) -> String {
    let assignment = if case.defsym { String::new() } else { format!("chosen = {};", case.expression) };
    let grammar = case.family == "grammar";
    let mut body =
        if grammar { "MEMORY { R : ORIGIN = 0x400000, LENGTH = 0x1000000 } ".to_owned() } else { String::new() };
    body += &format!("ffh_extra = 13; ffhello = 17; SECTIONS {{ . = {vma:#x}; .text : {{ anchor = .; *(.text) ");
    body += if case.inside { &assignment } else { "" };
    body += if grammar { " } > R " } else { " } " };
    body += if case.inside { "" } else { &assignment };
    body += " .probe ALIGN(0x1000) : { QUAD(chosen) }";
    body += if grammar { " > R" } else { "" };
    body + " exit_value = chosen & 255; }"
}

/// Run every case; each starts from a retained image of `chosen = 7`.
fn contracts(cases: &[Case]) {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj(
        "entry",
        ".globl ffh,FFH\n.set ffh,13\n.set FFH,14\n.globl _start\n_start: mov $60,%eax; mov $exit_value,%edi; syscall\n",
    );
    for (number, case) in cases.iter().enumerate() {
        let reference = if case.lld { reference_lld_path(Flavor::LdLld) } else { gnu_ld() };
        let bald = t.bald(if case.lld { "ld.lld" } else { "ld.bfd" });
        let cache = t.path(&format!("cache-{number}"));
        let why = format!(
            "{} {} lld={} inside={} defsym={}",
            case.family, case.expression, case.lld, case.inside, case.defsym
        );
        let _ = std::fs::remove_file(t.path("retained"));
        t.write("layout.ld", "SECTIONS { . = 0x400004; .text : { *(.text) } chosen = 7; exit_value = chosen; }");
        let initialized = t.run_cached(&bald, &["-T", "layout.ld", "entry.o", "-o", "retained"], &cache);
        assert!(initialized.status.success(), "{why}: {}", String::from_utf8_lossy(&initialized.stderr));
        let mut sequence = Vec::new();
        // Same script, output and response paths across an edit, repeat and restore.
        for vma in [0x400004, 0x402004, 0x402004, 0x400004] {
            t.write("layout.ld", &script(case, vma));
            let defsym = format!("--defsym=chosen={}", case.expression);
            let mut common = vec!["-T", "layout.ld", "entry.o"];
            if case.defsym {
                common.push(&defsym);
            }
            std::fs::write(t.path("reference"), "reference prior output").unwrap();
            let linked_reference = t.run(&reference, &[&common[..], &["-o", "reference"]].concat());
            let linked = linked_reference.status.success();
            assert_eq!(linked, accepted(case), "{why}: {}", String::from_utf8_lossy(&linked_reference.stderr));
            let before = std::fs::read(t.path("retained")).ok();
            let response: Vec<String> = [&common[..], &["-o", "retained"]].concat().into_iter().map(quoted).collect();
            t.write("link.rsp", &response.join(" "));
            let warm = t.run_cached(&bald, &["@link.rsp"], &cache);
            let _ = std::fs::remove_file(t.path("fresh"));
            let cold = t.run(&bald, &[&common[..], &["-o", "fresh"]].concat());
            for output in [&warm, &cold] {
                assert_eq!(output.status.success(), linked, "{why}: {}", String::from_utf8_lossy(&output.stderr));
            }
            let observation = if linked {
                let observation = observe(&t, "retained");
                assert_eq!(observation, observe(&t, "fresh"), "{why}");
                assert_eq!(observation, observe(&t, "reference"), "{why}");
                assert!(std::fs::read(t.path("retained")).unwrap() == std::fs::read(t.path("fresh")).unwrap(), "{why}");
                assert_eq!(observation.3, Some((observation.0 % 256) as i32), "{why}");
                Some(observation)
            } else {
                assert!(!t.path("fresh").exists(), "{why}");
                if !case.lld && !t.path("reference").exists() {
                    assert!(!t.path("retained").exists(), "{why}: failed cleanup differs");
                } else {
                    assert_eq!(std::fs::read(t.path("reference")).unwrap(), b"reference prior output", "{why}");
                    assert!(std::fs::read(t.path("retained")).ok() == before, "{why}: failure overwrote prior output");
                }
                None
            };
            sequence.push(observation);
        }
        assert_eq!(sequence[0], sequence[3], "{why}: restore");
    }
}

/// Every combination of `expressions`, dialects (GNU, then LLD unless
/// `gnu_only`), placements (outside, then inside `.text` when `placements`)
/// and `--defsym` (when `defsym`).
fn cases<'a>(
    family: &'a str,
    expressions: &[&'a str],
    gnu_only: bool,
    placements: bool,
    defsym: bool,
) -> Vec<Case<'a>> {
    let mut cases = Vec::new();
    for &expression in expressions {
        for lld in if gnu_only { &[false][..] } else { &[false, true] } {
            for variant in if placements || defsym { &[false, true][..] } else { &[false] } {
                let (inside, defsym) = if defsym { (false, *variant) } else { (*variant, false) };
                cases.push(Case { family, expression, lld: *lld, inside, defsym });
            }
        }
    }
    cases
}

#[test]
fn next_section_alignment_matches_gnu() {
    let expressions = [
        "NEXT(anchor)",
        "NEXT(.)",
        "NEXT(ADDR(.text))",
        "NEXT(ABSOLUTE(anchor))",
        "NEXT(3)",
        "NEXT(16)",
        "ALIGN(anchor)",
    ];
    contracts(&cases("next", &expressions, true, true, false));
}

#[test]
fn assert_values_and_refusals_match_references() {
    let expressions = [
        "ASSERT(7,\"ok\")",
        "ASSERT(anchor,\"ok\")",
        "ASSERT(.,\"ok\")",
        "ASSERT(7,\"ok\") + 3",
        "ABSOLUTE(ASSERT(7,\"ok\"))",
        "ASSERT(0,\"bad\")",
        "ASSERT(7,\"ok\") ? 11 : 22",
    ];
    contracts(&cases("assert", &expressions, false, true, false));
}

#[test]
fn block_next_and_region_function_grammar_match_references() {
    let expressions =
        ["NEXT(16)", "BLOCK(16)", "ABSOLUTE(NEXT(16))", "org(R)", "len(R)", "ORIGIN(R)", "LENGTH(R)", "ALIGN(16)"];
    contracts(&cases("grammar", &expressions, false, false, false));
}

#[test]
fn data_segment_end_spellings_match_references() {
    let expressions = [
        "DATA_SEGMENT_END(.)",
        "DATA_SEGMENT_END((.))",
        "DATA_SEGMENT_END(+.)",
        "DATA_SEGMENT_END(ABSOLUTE(.))",
        "DATA_SEGMENT_END(. + 0)",
        "DATA_SEGMENT_END( /*comment*/ . )",
        "DATA_SEGMENT_END(7)",
        "DATA_SEGMENT_END(anchor)",
        "DATA_SEGMENT_END(ABSOLUTE(7))",
    ];
    contracts(&cases("end-syntax", &expressions, false, true, false));
}

#[test]
fn numerals_in_scripts_and_defsym_match_references() {
    let expressions = [
        "08",
        "09",
        "019",
        "0789",
        "0081",
        "019K",
        "078M",
        "0199",
        "018K",
        "+019",
        "-019",
        "000",
        "09K",
        "019 * 2",
        "ffh",
        "FFH",
        "abh",
        "abcdh",
        "Ah",
        "fH",
        "ffx",
        "FFX",
        "ffh_extra",
        "ffhello",
        "0",
        "010",
        "0x17",
        "2K",
    ];
    contracts(&cases("numeric", &expressions, false, false, true));
}
