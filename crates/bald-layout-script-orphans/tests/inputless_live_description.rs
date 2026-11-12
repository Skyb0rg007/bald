use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;
use std::num::NonZeroU32;

#[test]
fn inputless_symbol_description_ends_the_gap_without_becoming_an_anchor() {
    for kept in [false, true] {
        let body = if kept { "__bss_start = .; *(.bss) . = ALIGN(16); __bss_end = .;" } else { "*(.bss)" };
        let script = bald_script_parse::parse_linking_for(
            &format!(
                "SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} . = ALIGN(0x1000); \
                 .data : {{ *(.data) }} .bss : {{ {body} }} _end = .; }}"
            ),
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let mut outputs = OutSecs::default();
        let text = outputs.add_unique(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
        let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        let sdata = outputs.add_unique(b".sdata", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        let sbss = outputs.add_unique(b".sbss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        let mut by_command = vec![None; script.commands().len()];
        let mut text_command = 0;
        for (command, description) in script.commands().iter().enumerate() {
            let Some(description) = description.output() else { continue };
            let id = match description.name.as_bytes() {
                b".text" => {
                    text_command = command;
                    text
                }
                b".bss" => bss,
                _ => continue,
            };
            by_command[command] = Some(id.index());
            outputs.secs[id].script_command = NonZeroU32::new(command as u32 + 1);
        }
        let mut fed = vec![false; outputs.secs.len()];
        for id in [text, sdata, sbss] {
            fed[id.index()] = true;
            outputs.secs[id].inputs.add_ordinary();
            outputs.secs[id].size = 4;
        }
        let positions = bald_layout_script_orphans::positions(
            &script,
            &outputs.secs,
            &fed,
            &by_command,
            true,
            &[],
            &[],
            Arch::Riscv64,
        );
        let expected = if kept { text_command } else { script.commands().len() - 1 } as i64;
        assert_eq!(positions[sdata.index()], Some((expected, 0)));
        assert_eq!(positions[sbss.index()], Some((expected, 1)));
    }
}
