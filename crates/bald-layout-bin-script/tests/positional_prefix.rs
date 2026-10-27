use bald_layout_bin_names::SyntheticNotes;
use bald_layout_bin_script::apply_script_order;
use bald_layout_script_types::OutSecs;

#[test]
fn addressed_empty_positional_descriptions_do_not_rebind_default_prefix() {
    for (body, binds) in [
        ("*(.text)", false),
        ("BYTE(1) *(.text)", true),
        ("marker = .; *(.text)", true),
    ] {
        let mut script = bald_script_parse::parse_linking_for(
            &format!("SECTIONS {{ .text 0x400000 : {{ {body} }} }} check = LOADADDR(.text);"),
            None,
            false,
            false,
        )
        .unwrap()
        .sections
        .unwrap();
        script.default_precedes = true;
        let mut outputs = OutSecs::default();
        let prefix = outputs.get_sec(b".text", 6, 1);
        outputs.secs[prefix.index()].size = 43;
        outputs.secs[prefix.index()].inputs = bald_output_section_bits::HostedInputs::ORDINARY;
        apply_script_order(
            &script,
            &mut outputs,
            &[],
            4096,
            &[],
            &[],
            (true, false, SyntheticNotes::default()),
        )
        .unwrap();
        assert_eq!(
            outputs.secs[prefix.index()].script_command.is_some(),
            binds,
            "{body}"
        );
        assert_eq!(
            outputs.secs[prefix.index()].addr,
            0,
            "binning must not address prefix: {body}"
        );
    }
}
