use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use bald_elf_types::{Arch, PF_R, PF_W, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;
use bald_layout_segments::build_load_segments;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, OutputSection, SecCommand, Sections};

#[test]
fn unfed_body_alignment_owns_permissions_only_when_it_allocates_padding() {
    let script = Sections::from_parsed(
        vec![Command::Output(Box::new(OutputSection {
            name: ".rodata1".into(),
            body: vec![SecCommand::Assign(Assign {
                wrapped_name: None,
                id: AssignId::from_u32(0),
                name: ".".into(),
                expr: Expr::Align(None, Box::new(Expr::Num(64))),
                provide: false,
                overlay_boundary: false,
                hidden: false,
            })],
            ..Default::default()
        }))],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    let mut outputs = OutSecs::default();
    let rodata = outputs.add_unique(b".rodata", SHF_ALLOC, SHT_PROGBITS);
    let table = outputs.get_script_sec(b".rodata1", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 0);
    let frame = outputs.add_unique(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[rodata].size = 1;
    outputs.secs[frame].size = 1;
    let order = [rodata, table, frame];
    for size in [0, 1] {
        outputs.secs[table].size = size;
        let (segments, _) = build_load_segments(
            &Diagnostics::default(),
            &outputs.secs,
            &order,
            (Magic::Normal, Arch::X86_64, false),
            true,
            4096,
            &[],
            (false, false, false),
            (false, Some(&script), false, 0x400000),
        );
        let permissions = segments.iter().fold(0, |flags, segment| flags | segment.flags);
        assert_eq!(permissions, if size == 0 { PF_R } else { PF_R | PF_W });
    }
}
