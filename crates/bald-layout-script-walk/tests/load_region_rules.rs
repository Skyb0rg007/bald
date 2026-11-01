use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_sections::Command;
use std::num::NonZeroU32;

fn walk(script: &str, lld: bool, facts: &[(&[u8], u64, u64, u64)]) -> Vec<OutputSection> {
    let sections = bald_script_parse::parse_linking_for(script, None, false, lld)
        .unwrap()
        .sections
        .unwrap();
    let mut outputs: Vec<_> = facts
        .iter()
        .map(|&(name, size, align, flags)| {
            let command = sections
                .commands()
                .iter()
                .position(|c| matches!(c, Command::Output(o) if o.name == name))
                .unwrap();
            OutputSection {
                mbind_node: 0,
                name: name.into(),
                flags,
                sh_type: 1,
                script_command: NonZeroU32::new(command as u32 + 1),
                align,
                size,
                entsize: 0,
                addr: 0,
                lma: Lma::new(0),
                offset: FileOffset::new(0),
                rank: 0,
                inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                script_name_primary: true,
                backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
            }
        })
        .collect();
    let order: Vec<_> = (0..outputs.len())
        .map(|i| OutputSectionId::from_u32(i as u32))
        .collect();
    let anchors: Vec<_> = outputs
        .iter()
        .map(|o| o.script_index().unwrap() as i64)
        .collect();
    bald_layout_script_walk::one_pass(
        &mut outputs,
        &mut [],
        &PassInputs {
            reserved_loads: 0,
            empty_retention: Default::default(),
            reuse: None,
            layout: ScriptLayoutInputs {
                early_defined: None,
                sections: &sections,
                order: &order,
                script_dots: &[],
                object_symbols: &Default::default(),
                provided_symbols: &Default::default(),
                base: 0x400000,
                page: 4096,
                segments: bald_layout_placement::SegmentRules::gnu(false),
                headerless: false,
                load_headers: false,
                always_made: &[],
            },
            plans: &[],
            anchors: &anchors,
            dots: &Default::default(),
            previous_sections: &Default::default(),
            previous_relro_len: None,
            previous_symbols: None,
            headers_size: 64,
            assign_addresses: true,
            relocatable: false,
            lld,
            injected_tails: &[],
            linker_made: &[],
        },
        bald_elf_types::Arch::X86_64,
    )
    .unwrap();
    outputs
}
#[test]
fn lld_overlay_successor_keeps_last_member_delta() {
    for memory in [false, true] {
        for third in [false, true] {
            let prefix = if memory {
                "MEMORY { ROM (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x800000, LENGTH = 1M }"
            } else {
                ""
            };
            let script = format!(
                "{prefix} SECTIONS {{ OVERLAY 0x880000 : AT(0x4f0000) {{ .one {{ *(.one) }} .two {{ *(.two) }} {} }} .next : {{ *(.next) }} .tail : {{ *(.tail) }} }}",
                if third { ".three { *(.three) }" } else { "" }
            );
            let mut facts = vec![(b".one".as_slice(), 16, 1, 3), (b".two", 4, 1, 3)];
            if third {
                facts.push((b".three", 2, 1, 3));
            }
            facts.extend([(b".next".as_slice(), 8, 1, 3), (b".tail", 1, 1, 3)]);
            let out = walk(&script, true, &facts);
            let next = &out[out.len() - 2];
            assert_eq!(next.lma.get(), if third { 0x4f0024 } else { 0x4f0020 });
            assert_eq!(out.last().unwrap().lma.get(), next.lma.get() + 8);
        }
    }
}
#[test]
fn gnu_overlay_chains_all_members_after_reset() {
    let out = walk(
        "MEMORY { ROM (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x800000, LENGTH = 1M } SECTIONS { .data : { *(.data) } > RAM AT> ROM OVERLAY : { .one { *(.one) } .two { *(.two) } .three { *(.three) } .four { *(.four) } } > RAM }",
        false,
        &[
            (b".data", 8, 1, 3),
            (b".one", 16, 1, 3),
            (b".two", 4, 1, 3),
            (b".three", 2, 1, 3),
            (b".four", 1, 1, 3),
        ],
    );
    assert_eq!(
        out.iter().map(|o| o.lma.get()).collect::<Vec<_>>(),
        [0x400000, 0x400008, 0x800008, 0x80000c, 0x80000e]
    );
}
#[test]
fn lld_load_region_spends_padding_independently_of_kept_offset() {
    for text in [1, 5] {
        let out = walk(
            "MEMORY { rom : ORIGIN = 0x1000, LENGTH = 64K ram : ORIGIN = 0x20004, LENGTH = 64K } SECTIONS { .text : { *(.text) } > rom .d1 : { *(.d1) } > ram AT> rom .d2 : { *(.d2) } > ram AT> rom .r1 : { *(.r1) } > rom }",
            true,
            &[
                (b".text", text, 1, 6),
                (b".d1", 1, 1, 3),
                (b".d2", 8, 16, 3),
                (b".r1", 1, 1, 2),
            ],
        );
        assert_eq!(out[2].lma.get(), 0x1000 + text + 12);
        assert_eq!(out[3].addr, if text == 1 { 0x1018 } else { 0x1028 });
    }
}
#[test]
fn gnu_nonalloc_does_not_spend_load_region() {
    for kind in ["COPY", "INFO", "DSECT", "OVERLAY", "NOLOAD"] {
        let script = format!(
            "MEMORY {{ ROM : ORIGIN = 0x1000, LENGTH = 64K RAM : ORIGIN = 0x20000, LENGTH = 64K }} SECTIONS {{ .data : {{ *(.data) }} > RAM AT> ROM .heap ({kind}) : {{ *(.heap) }} > RAM AT> ROM .next : {{ *(.next) }} > RAM AT> ROM }}"
        );
        let out = walk(
            &script,
            false,
            &[
                (b".data", 8, 1, 3),
                (b".heap", 0x400, 1, if kind == "NOLOAD" { 3 } else { 0 }),
                (b".next", 4, 1, 3),
            ],
        );
        assert_eq!(
            out[2].lma.get(),
            if kind == "NOLOAD" { 0x1408 } else { 0x1008 },
            "{kind}"
        );
    }
}

#[test]
fn gnu_every_statement_preserves_load_region_inheritance() {
    for body in [
        "*(.missing)",
        ". += 0;",
        ". = .;",
        ". = ALIGN(8);",
        "s = .; KEEP(*(.missing)) e = .;",
    ] {
        for kept in [false, true] {
            let script = format!(
                "MEMORY {{ ROM : ORIGIN = 0x1000, LENGTH = 64K RAM : ORIGIN = 0x20000, LENGTH = 64K }} SECTIONS {{ .data : {{ *(.data) }} > RAM AT> ROM .empty : {{ {body} }} > RAM .next : {{ *(.next) }} > RAM }}"
            );
            let mut facts = vec![(b".data".as_slice(), 9, 1, 3)];
            if kept {
                facts.push((b".empty", 0, 1, 0));
            }
            facts.push((b".next", 4, 1, 3));
            let out = walk(&script, false, &facts);
            assert_eq!(out.last().unwrap().lma.get(), 0x1009, "{body}, kept={kept}");
            if kept {
                assert_eq!(out[1].lma.get(), 0x1009);
            }
        }
    }
}

#[test]
fn gnu_overlay_uses_previous_region_load_end() {
    let out = walk(
        "MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 64K RAM : ORIGIN = 0x20000, LENGTH = 64K } SECTIONS { .early : { *(.early) } > RAM .data : { *(.data) } > RAM AT> ROM OVERLAY : { .one { *(.one) } .two { *(.two) } .three { *(.three) } } > RAM }",
        false,
        &[
            (b".early", 16, 1, 3),
            (b".data", 6, 1, 3),
            (b".one", 7, 1, 3),
            (b".two", 3, 1, 3),
            (b".three", 2, 1, 3),
        ],
    );
    assert_eq!(out[2].lma.get(), 0x1006);
    assert_eq!(out[3].lma.get(), 0x20010);
    assert_eq!(out[4].lma.get(), 0x20013);
}

#[test]
fn gnu_explicit_vma_resets_load_inheritance() {
    for address in ["ALIGN(16)", "0x20100"] {
        let out = walk(
            &format!("MEMORY {{ ROM : ORIGIN = 0x1000, LENGTH = 64K RAM : ORIGIN = 0x20000, LENGTH = 64K }} SECTIONS {{ .data : {{ *(.data) }} > RAM AT> ROM .explicit {address} : {{ *(.explicit) }} > RAM .next : {{ *(.next) }} > RAM }}"),
            false,
            &[(b".data", 9, 1, 3), (b".explicit", 8, 1, 3), (b".next", 4, 1, 3)],
        );
        assert_eq!(out[1].lma.get(), out[1].addr);
        assert_eq!(out[2].lma.get(), out[2].addr);
    }
}

#[test]
fn gnu_removed_statement_updates_region_pair() {
    for trailer in ["", "AT> ROM", "> RAM2 AT> ROM"] {
        let out = walk(
            &format!("MEMORY {{ ROM : ORIGIN = 0x1000, LENGTH = 64K RAM : ORIGIN = 0x20000, LENGTH = 64K RAM2 : ORIGIN = 0x30000, LENGTH = 64K }} SECTIONS {{ .data : {{ *(.data) }} > RAM AT> ROM .empty : {{ . += 0; }} {trailer} .next : {{ *(.next) }} > RAM }}"),
            false,
            &[(b".data", 8, 1, 3), (b".next", 4, 1, 3)],
        );
        assert_eq!(out[1].lma.get(), out[1].addr, "{trailer}");
    }
}
