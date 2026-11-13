use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_DYNAMIC, SHT_DYNSYM, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;
use std::num::NonZeroU32;

#[test]
fn selector_free_ordinary_descriptions_do_not_end_the_final_orphan_gap() {
    for memory in [false, true] {
        for body in ["mark = .; BYTE(1);", "mark = .;"] {
            check(memory, ".data", body, true);
        }
        // Keep absent synthetic histories and unmatched selectors conservative.
        check(memory, ".got", "mark = .; BYTE(1);", false);
        check(memory, ".renamed", "mark = .; *(.bss)", false);
    }
}

fn check(memory: bool, name: &str, body: &str, after_description: bool) {
    let regions = if memory { "MEMORY { RAM (rwx) : ORIGIN = 0x1000, LENGTH = 0x1000000 }" } else { "" };
    let script = bald_script_parse::parse_linking_for(
        &format!("{regions} SECTIONS {{ .text 0x400000 : {{ *(.text) }} {name} 0x800000 : {{ {body} }} }}"),
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = OutSecs::default();
    let text = outputs.add_unique(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
    let description = outputs.add_unique(name.as_bytes(), SHF_ALLOC, SHT_PROGBITS);
    let dynsym = outputs.add_unique(b".dynsym", SHF_ALLOC, SHT_DYNSYM);
    let dynamic = outputs.add_unique(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC);
    let mut by_command = vec![None; script.commands().len()];
    let mut text_command = 0;
    let mut description_command = 0;
    for (command, item) in script.commands().iter().enumerate() {
        let Some(output) = item.output() else { continue };
        let id = if output.name.as_bytes() == b".text" {
            text_command = command;
            text
        } else {
            description_command = command;
            description
        };
        outputs.secs[id].script_command = NonZeroU32::new(command as u32 + 1);
        by_command[command] = Some(id.index());
    }
    for id in [text, description, dynsym, dynamic] {
        outputs.secs[id].size = 1;
    }
    outputs.secs[text].inputs.add_ordinary();
    for id in [dynsym, dynamic] {
        outputs.secs[id].set_generated_alignment(8);
    }
    let mut fed = vec![false; outputs.secs.len()];
    fed[text.index()] = true;
    let positions =
        bald_layout_script_orphans::positions(&script, &outputs.secs, &fed, &by_command, true, &[], &[], Arch::X86_64);
    let anchor = if after_description { description_command } else { text_command } as i64;
    assert_eq!(positions[dynamic.index()], Some((anchor, u32::from(memory))), "{memory}/{name}/{body}");
    assert_eq!(positions[dynsym.index()], Some((if memory { anchor } else { -1 }, 0)), "{memory}/{name}/{body}");
}
