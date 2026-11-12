use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_insert_contract::bounds::{evaluate, replay_assignments};
use bald_layout_script_types::OutSecs;
use std::num::NonZeroU32;

#[test]
fn kept_empty_inputs_advance_bounds_but_removed_labels_do_not() {
    for keep in [false, true] {
        let selector = |name: &str| {
            if keep { format!("KEEP(*({name}))") } else { format!("*({name})") }
        };
        let script = bald_script_parse::parse(&format!(
            "SECTIONS {{ .data_end : {{ {} }} }} INSERT AFTER .data;\n\
             SECTIONS {{ .image_end : {{ {} }} }} INSERT AFTER .bss;",
            selector(".data_end"),
            selector(".image_end"),
        ))
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = OutSecs::default();
        let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let data_end = outputs.add_unique(b".data_end", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        let image_end = outputs.add_unique(b".image_end", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        for (id, address, size, alignment) in
            [(data, 0x1000, 3, 1), (data_end, 0x1008, 0, 8), (bss, 0x1020, 100, 32), (image_end, 0x10c0, 0, 64)]
        {
            outputs.secs[id].addr = address;
            outputs.secs[id].size = size;
            outputs.secs[id].align = alignment;
            outputs.secs[id].inputs.add_ordinary();
        }
        for (command, id) in [data_end, image_end].into_iter().enumerate() {
            outputs.secs[id].script_command = NonZeroU32::new(command as u32 + 1);
        }
        let order = [data, data_end, bss, image_end];
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let bounds = evaluate(Some(&script), &outputs.secs, &order, arch, (0x1000, 1, false, 32)).unwrap();
            assert_eq!(bounds.file, if keep { 0x1008 } else { 0x1003 });
            assert_eq!(bounds.image, if keep { 0x10c0 } else { 0x1088 });
            let mut values = rustc_hash::FxHashMap::default();
            replay_assignments(&script, &outputs.secs, &order, arch, (0, 0x1008), (1, false), &mut values);
            assert_eq!(values[b"_end".as_slice()], if keep { 0x10c0 } else { 0x1088 });
        }
    }
}
