use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_insert_contract::bounds::{evaluate, replay_assignments};
use bald_layout_script_types::OutSecs;
use bald_script_decls::Insert;
use bald_script_sections::{Command, Sections};
use std::num::NonZeroU32;

#[test]
fn before_bss_splices_precede_only_the_targets_final_bss_assignment() {
    let mut outputs = OutSecs::default();
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let keep = outputs.add_unique(b".keep", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    for (index, id) in [data, keep, bss].into_iter().enumerate() {
        outputs.secs[id].addr = 0x1000 + index as u64 * 8;
        outputs.secs[id].size = 8;
        outputs.secs[id].align = 8;
    }
    outputs.secs[keep].script_command = NonZeroU32::new(1);
    let order = [data, keep, bss];
    let script = Sections::from_parsed(
        vec![Command::Discard(vec![].into())],
        vec![],
        vec![Insert { start: 0, end: 1, after: false, section: ".bss".into() }],
        vec![],
        vec![],
        vec![],
    );
    for (arch, expected) in [
        (Arch::X86_64, 0x1010),
        (Arch::X86, 0x1010),
        (Arch::Aarch64, 0x1010),
        (Arch::Arm, 0x1010),
        (Arch::M68k, 0x1010),
        (Arch::Sparc64, 0x1010),
        (Arch::Ppc64, 0x1010),
        (Arch::Ppc64V1, 0x1010),
        (Arch::S390x, 0x1010),
        (Arch::Riscv64, 0x1008),
        (Arch::LoongArch64, 0x1008),
        (Arch::Ppc32, 0x1008),
        (Arch::Sh4, 0x1008),
    ] {
        let bounds = evaluate(Some(&script), &outputs.secs, &order, arch, (0x1000, 1, false, 8)).unwrap();
        assert_eq!(bounds.bss, expected, "{arch:?}: initial assignment");
        let mut values = rustc_hash::FxHashMap::default();
        values.insert(b"__bss_start".to_vec(), 0x1008);
        replay_assignments(&script, &outputs.secs, &order, arch, (0, 0x1010), (1, false), &mut values);
        assert_eq!(values[b"__bss_start".as_slice()], expected, "{arch:?}: replay after splice");
    }
}

#[test]
fn x86_edata_includes_orphan_sdata_but_precedes_after_data1_fragments() {
    for with_data1 in [false, true] {
        let mut outputs = OutSecs::default();
        let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let sdata = outputs.add_unique(b".sdata", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let mut order = vec![data, sdata];
        outputs.secs[data].addr = 0x1000;
        outputs.secs[data].size = 8;
        outputs.secs[sdata].addr = 0x1008;
        outputs.secs[sdata].size = 4;
        let expected = if with_data1 {
            let data1 = outputs.add_unique(b".data1", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            outputs.secs[data1].addr = 0x1010;
            outputs.secs[data1].size = 8;
            order.push(data1);
            0x1018
        } else {
            0x100c
        };
        let insert = outputs.add_unique(b".insert", SHF_ALLOC, SHT_PROGBITS);
        outputs.secs[insert].addr = expected;
        outputs.secs[insert].size = 4;
        outputs.secs[insert].script_command = NonZeroU32::new(1);
        let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        outputs.secs[bss].addr = (expected + 4).next_multiple_of(8);
        outputs.secs[bss].size = 8;
        order.extend([insert, bss]);
        let script = Sections::from_parsed(
            vec![Command::Discard(vec![].into())],
            vec![],
            vec![Insert { start: 0, end: 1, after: true, section: ".data1".into() }],
            vec![],
            vec![],
            vec![],
        );
        for arch in [Arch::X86_64, Arch::X86] {
            let bounds = evaluate(Some(&script), &outputs.secs, &order, arch, (0x1000, 1, false, 1)).unwrap();
            assert_eq!(bounds.file, expected);
            let mut values = rustc_hash::FxHashMap::default();
            values.insert(b"_edata".to_vec(), expected);
            replay_assignments(&script, &outputs.secs, &order, arch, (0, expected + 4), (1, false), &mut values);
            assert_eq!(values[b"_edata".as_slice()], expected);
        }
    }
}

#[test]
fn an_orphan_sbss_after_bss_is_inside_the_clear_range_without_moving_its_start() {
    let mut outputs = OutSecs::default();
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    let keep = outputs.add_unique(b".keep", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let sbss = outputs.add_unique(b".sbss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    for (index, id) in [data, keep, bss, sbss].into_iter().enumerate() {
        outputs.secs[id].addr = 0x1000 + index as u64 * 8;
        outputs.secs[id].size = 8;
        outputs.secs[id].align = 8;
    }
    outputs.secs[keep].script_command = NonZeroU32::new(1);
    let order = [data, keep, bss, sbss];
    let script = Sections::from_parsed(
        vec![Command::Discard(vec![].into())],
        vec![],
        vec![Insert { start: 0, end: 1, after: false, section: ".bss".into() }],
        vec![],
        vec![],
        vec![],
    );
    for arch in [Arch::X86_64, Arch::X86, Arch::Aarch64, Arch::Arm, Arch::S390x, Arch::M68k, Arch::Sparc64] {
        let bounds = evaluate(Some(&script), &outputs.secs, &order, arch, (0x1000, 1, false, 8)).unwrap();
        assert_eq!(bounds.bss, 0x1010, "{arch:?}");
        assert!(bounds.bss <= outputs.secs[sbss].addr && bounds.image >= outputs.secs[sbss].addr + 8);
        let mut values = rustc_hash::FxHashMap::default();
        values.insert(b"__bss_start".to_vec(), 0x1008);
        replay_assignments(&script, &outputs.secs, &order, arch, (0, 0x1010), (1, false), &mut values);
        assert_eq!(values[b"__bss_start".as_slice()], 0x1010, "{arch:?}");
    }
}
