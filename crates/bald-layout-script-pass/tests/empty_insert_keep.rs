use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_script_types::{OutSecs, ScriptSecPlan};
use std::num::NonZeroU32;

#[test]
fn final_order_keeps_only_insert_descriptions_whose_keep_matched_an_input() {
    let script = bald_script_parse::parse(
        "SECTIONS { .kept : { KEEP(*(.kept)) } .unmatched : { KEEP(*(.unmatched)) } \
         .unkept : { *(.unkept) } } INSERT AFTER .bss;",
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = OutSecs::default();
    let mut plans = Vec::new();
    let mut order = Vec::new();
    for (command, name) in [b".kept".as_slice(), b".unmatched", b".unkept"].into_iter().enumerate() {
        let id = outputs.add_unique(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        outputs.secs[id].script_command = NonZeroU32::new(command as u32 + 1);
        if command != 1 {
            outputs.secs[id].inputs.add_ordinary();
        }
        plans.push(ScriptSecPlan {
            input_policy: if command == 0 { 2 } else { 0 },
            memory_eligible: true,
            zero_contents: false,
            address_sensitive: false,
            out_sec: id,
            subalign: None,
            items: Vec::new(),
            order_groups: Vec::new(),
        });
        order.push(id);
    }
    let kept = bald_layout_script_pass::kept_backend_inputs(&outputs.secs, Arch::X86_64, Some(&script), &plans);
    assert_eq!(kept, [true, false, false]);
    bald_layout_segments::drop_empty_sections(
        &outputs.secs,
        &mut order,
        Some(&script),
        &[],
        false,
        |_| false,
        || (vec![true, false, true], kept),
    );
    assert_eq!(order, [plans[0].out_sec]);
}
