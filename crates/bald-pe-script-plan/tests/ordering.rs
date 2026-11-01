use bald_coff::CoffObject;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};

fn bytes(names: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0u8; 20 + 40 * names.len()];
    b[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[2..4].copy_from_slice(&(names.len() as u16).to_le_bytes());
    for (i, name) in names.iter().enumerate() {
        let at = 20 + i * 40;
        b[at..at + name.len()].copy_from_slice(name);
        b[at + 36..at + 40].copy_from_slice(&0x40100040u32.to_le_bytes());
        b[at + 16..at + 20].copy_from_slice(&1u32.to_le_bytes());
        let off = b.len() as u32;
        b[at + 20..at + 24].copy_from_slice(&off.to_le_bytes());
        b.push(i as u8);
    }
    b
}
fn check(script: &str, archive: bool, reverse: bool) -> Vec<Vec<Placement>> {
    let data = bytes(&[b".ta", b".tb"]);
    let mut objects = vec![
        CoffObject::parse("lib.a(a.o)", &data).unwrap(),
        CoffObject::parse("b.o", &data).unwrap(),
    ];
    if archive {
        objects[0].origin = objects[0].origin.with_archive_name_len(5);
    }
    let id = OutputSectionId::from_usize_unchecked(0);
    let mut order = Vec::new();
    for oi in 0..2 {
        for si in 0..2 {
            order.push((InputSectionRef::from_indices_unchecked(oi, si), id, 0));
        }
    }
    if reverse {
        order.reverse();
    }
    let mut plan = SectionPlan {
        script_outputs: Vec::new(),
        contribution_order: order,
        comdats: vec![],
        outsecs: vec![OutSec {
            name: b".out".to_vec(),
            chars: 0,
            align: 1,
            size: 0,
            rva: 0,
            file_off: 0,
            has_raw: false,
            initialized_size: None,
        }],
        out_index: [(b".out".as_slice(), id)].into_iter().collect(),
        placements: vec![
            vec![
                Placement {
                    out: id,
                    ..Default::default()
                };
                2
            ];
            2
        ],
        traditional_import: None,
        warnings: vec![],
        deferred_merges: vec![],
    };
    let script = bald_script::parse(script).unwrap();
    bald_pe_script_plan::apply(
        &objects,
        script.sections.as_ref().unwrap(),
        &mut plan,
        4096,
        0x140000000,
    )
    .unwrap();
    plan.placements
}
#[test]
fn unsorted_patterns_interleave_in_section_order() {
    let p = check("SECTIONS { .out : { *(.tb .ta) } }", false, false);
    assert_eq!(
        [p[0][0].off, p[0][1].off, p[1][0].off, p[1][1].off],
        [0, 1, 2, 3]
    );
}
#[test]
fn archive_members_and_exclusions_use_provenance() {
    for selector in [
        "lib.a:a.o(.ta .tb)",
        "*:a.o(.ta .tb)",
        "*(EXCLUDE_FILE(*b.o) .ta .tb)",
    ] {
        let p = check(
            &format!("SECTIONS {{ .out : {{ {selector} }} }}"),
            true,
            true,
        );
        assert_eq!([p[0][0].off, p[0][1].off], [0, 1]);
    }
}
#[test]
fn orphans_retain_placement_sequence_even_at_equal_offsets() {
    let p = check("SECTIONS { .out : { *(.absent) } }", false, true);
    assert_eq!(
        [p[0][0].off, p[0][1].off, p[1][0].off, p[1][1].off],
        [3, 2, 1, 0]
    );
}
