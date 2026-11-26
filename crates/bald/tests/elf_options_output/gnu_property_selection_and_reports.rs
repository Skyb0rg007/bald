//! `.note.gnu.property` feature bits aggregated over the inputs a link
//! selects (GC, archives, partial links, forced features) and the reports of
//! inputs that lack them, by bald and its GNU ld 2.44 or LLD reference.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::Flavor;
use std::collections::BTreeMap;
use std::path::PathBuf;

const X86_FEATURES: u32 = 0xc000_0002;
const AARCH64_FEATURES: u32 = 0xc000_0000;

fn note(kind: u32, bits: u32, elf32: bool) -> String {
    if elf32 {
        format!(
            ".section .note.gnu.property,\"a\",@note\n.p2align 2\n.long 4,12,5\n.asciz \"GNU\"\n.long {kind},4,{bits}\n"
        )
    } else {
        format!(
            ".section .note.gnu.property,\"a\",@note\n.p2align 3\n.long 4,16,5\n.asciz \"GNU\"\n.long {kind},4,{bits},0\n"
        )
    }
}

/// Every property of the image's `.note.gnu.property` by type.
fn properties(links: &AsmLinks, image: &str) -> BTreeMap<u32, u32> {
    let path = links.path(image);
    let elf = Image::read(&path);
    let align = if std::fs::read(&path).unwrap()[4] == 2 { 8 } else { 4 };
    let Some(section) = elf.sections.iter().find(|section| section.name == ".note.gnu.property") else {
        return BTreeMap::new();
    };
    let data = elf.contents(section);
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut result = BTreeMap::new();
    let mut at = 0;
    while at < data.len() {
        assert_eq!((word(at), word(at + 8)), (4, 5));
        assert_eq!(&data[at + 12..at + 16], b"GNU\0");
        let end = at + 16 + word(at + 4) as usize;
        at += 16;
        while at < end {
            assert_eq!(word(at + 4), 4);
            result.insert(word(at), word(at + 8));
            at = (at + 12).next_multiple_of(align);
        }
        assert_eq!(at, end);
    }
    result
}

/// GNU ld 2.44 and bald, or LLD and bald as `ld.lld`.
fn pair(links: &AsmLinks, gnu: bool) -> [PathBuf; 2] {
    if gnu { links.pairs()[0].clone() } else { links.lld_pair(Flavor::LdLld) }
}

#[test]
fn selected_inputs_partial_links_and_forced_features_set_property_bits() {
    let Some(links) = AsmLinks::ready(&["ar"], true) else { return };
    for (arch, kind, forced) in
        [("x86_64", X86_FEATURES, "ibt"), ("i686", X86_FEATURES, "ibt"), ("aarch64", AARCH64_FEATURES, "force-bti")]
    {
        let target = format!("{arch}-linux-gnu");
        let elf32 = arch == "i686";
        let emulation: &[&str] = if elf32 { &["-m", "elf_i386"] } else { &[] };
        let main =
            links.obj_for("main", &target, &[], &format!(".text\n.globl _start\n_start:ret\n{}", note(kind, 1, elf32)));
        for bits in [None, Some("1"), Some("3"), Some("duplicate"), None] {
            let member_note = match bits {
                None => String::new(),
                Some("duplicate") => note(kind, 1, elf32) + &note(kind, 3, elf32),
                Some(bits) => note(kind, bits.parse().unwrap(), elf32),
            };
            let member = links.obj_for(
                "member",
                &target,
                &[],
                &format!(".section .text.dead,\"ax\"\n.globl unused\nunused:ret\n{member_note}"),
            );
            let archive = links.archive("member", &[&member]);
            for gnu in if arch == "aarch64" { vec![false] } else { vec![true, false] } {
                let [reference, bald] = pair(&links, gnu);
                for (selected, force) in [(false, false), (false, true), (true, false), (true, true)] {
                    let mut flags = [emulation, &["--gc-sections"]].concat();
                    if force {
                        flags.extend(["-z", if arch != "aarch64" && !gnu { "force-ibt" } else { forced }]);
                    }
                    let inputs = [main.as_str(), if selected { &member } else { &archive }];
                    let args = [&flags[..], &inputs].concat();
                    let what = (arch, bits, selected, force, gnu);
                    links.link_to_ok(&reference, "ref", &args, false);
                    links.incremental_pair(&bald, &args, true);
                    let output = properties(&links, "out");
                    assert_eq!(output, properties(&links, "ref"), "{what:?}");
                    let expected = force || !selected || bits.is_some();
                    assert_eq!(output.get(&kind).copied().unwrap_or(0) & 1, u32::from(expected), "{what:?}");
                    assert!(!Image::read(&links.path("out")).has(".text.dead"), "{what:?}");
                    for (linker, name) in [(&reference, "ref"), (&bald, "bald")] {
                        let partial = format!("part-{name}.o");
                        links.link_to_ok(linker, &partial, &[&["-r"], emulation, &inputs].concat(), false);
                        links.link_to_ok(
                            linker,
                            &format!("final-{name}"),
                            &[&flags[..], &[partial.as_str()]].concat(),
                            false,
                        );
                    }
                    assert_eq!(properties(&links, "final-bald"), properties(&links, "final-ref"), "{what:?}");
                }
            }
        }
    }
}

/// The forced output bit does not imply every input has it: a selected input
/// without the note is reported, except that GNU suppresses reports of forced
/// x86 features and LLD does not. PLT entries start with a landing pad.
#[test]
fn inputs_missing_a_forced_feature_are_reported_and_plts_land() {
    let Some(links) = AsmLinks::ready(&["ar"], true) else { return };
    for (arch, kind, force, report, feature) in [
        ("x86_64", X86_FEATURES, "ibt", "cet-report=warning", "IBT"),
        ("aarch64", AARCH64_FEATURES, "force-bti", "bti-report=warning", "BTI"),
    ] {
        let target = format!("{arch}-linux-gnu");
        let call = if arch == "x86_64" { "call foo@PLT" } else { "bl foo" };
        let main = links.obj_for(
            "main",
            &target,
            &[],
            &format!(".text\n.globl _start\n_start:{call}\nret\n{}", note(kind, 1, false)),
        );
        let lib = links.obj_for(
            "lib",
            &target,
            &[],
            &format!(".text\n.globl foo\n.type foo,@function\nfoo:ret\n{}", note(kind, 1, false)),
        );
        let missing = links.obj_for("missing", &target, &[], ".data\n.long 42\n");
        let archive = links.archive("missing", &[&missing]);
        for gnu in if arch == "x86_64" { vec![true, false] } else { vec![false] } {
            let [reference, bald] = pair(&links, gnu);
            links.link_to_ok(&bald, "lib.so", &["-shared", &lib], false);
            for selected in [false, true] {
                let forced = if arch == "x86_64" && !gnu { "force-ibt" } else { force };
                let flags = ["--gc-sections", "-z", forced, "-z", report];
                let args =
                    [&flags[..], &[main.as_str(), "lib.so", if selected { &missing } else { &archive }]].concat();
                links.link_to_ok(&reference, "ref", &args, false);
                let log = links.incremental_pair(&bald, &args, true);
                assert_eq!(properties(&links, "out"), properties(&links, "ref"), "{arch} {gnu} {selected}");
                let expected = selected && !(arch == "x86_64" && gnu);
                assert_eq!(log.contains("missing.o") && log.contains(feature), expected, "{log}");
                for image in ["out", "ref"] {
                    let elf = Image::read(&links.path(image));
                    if arch == "aarch64" {
                        assert_eq!(&elf.contents(elf.expect(".plt"))[..4], &[0x5f, 0x24, 0x03, 0xd5], "{image}");
                    } else {
                        let pad = [0xf3, 0x0f, 0x1e, 0xfa];
                        let landed = elf.sections.iter().filter(|section| section.name.starts_with(".plt"));
                        assert!(landed.into_iter().any(|section| elf.contents(section).windows(4).any(|w| w == pad)));
                    }
                }
            }
        }
    }
}
