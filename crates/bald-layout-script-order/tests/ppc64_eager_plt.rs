use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_insert_contract::target_order;
use bald_layout_script_order::insert_order;
use bald_layout_script_types::OutSecs;
use bald_script_decls::Insert;
use bald_script_sections::{Command, OutputSection, Sections};

#[test]
fn ppc64_insert_fragments_stay_on_the_correct_side_of_the_slot_table() {
    for (anchor, after, names) in [
        (".dynamic", true, [".dynamic", ".marker", ".plt", ".got", ".data"]),
        (".plt", false, [".dynamic", ".marker", ".plt", ".got", ".data"]),
        (".plt", true, [".dynamic", ".plt", ".marker", ".got", ".data"]),
        (".got", true, [".dynamic", ".plt", ".got", ".marker", ".data"]),
    ] {
        let mut script = Sections::from_parsed(
            vec![Command::Output(Box::new(OutputSection { name: ".marker".into(), ..Default::default() }))],
            vec![],
            vec![Insert { start: 0, end: 1, after, section: anchor.into() }],
            vec![],
            vec![],
            vec![],
        );
        script.z.now = true;
        for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
            let mut outputs = OutSecs::default();
            let mut order: Vec<_> = [b".data".as_slice(), b".got", b".plt", b".dynamic"]
                .map(|name| outputs.get_sec(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS))
                .into();
            order.sort_by_key(|&id| {
                target_order(arch, Some(true), &outputs.secs[id].name, outputs.secs[id].flags, SHT_PROGBITS)
            });
            let marker = outputs.get_script_sec(b".marker", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
            order.push(marker);
            insert_order(&script, (arch, false), &outputs.secs, &mut order).unwrap();
            let actual: Vec<_> = order.iter().map(|&id| std::str::from_utf8(&outputs.secs[id].name).unwrap()).collect();
            assert_eq!(actual, names, "{arch:?} {anchor} after={after}");
        }
    }
}
