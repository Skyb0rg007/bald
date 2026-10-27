use bald_script_parse::parse_linking_for;
use bald_script_sections::Command;

#[test]
fn only_the_first_member_leads_an_overlay_group() {
    for lld in [false, true] {
        let script = parse_linking_for(
            "SECTIONS { OVERLAY 0x5000 : AT(0x9000) { .e { } .one { BYTE(1) } .two { } } }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = script.sections.unwrap();
        let members: Vec<_> = sections
            .commands()
            .iter()
            .filter_map(|command| match command {
                Command::Output(output) => Some((
                    output.overlay_lead,
                    output.addr.is_some(),
                    output.at.is_some(),
                )),
                Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
            })
            .collect();
        // The lead carries the group's address and load address.
        assert_eq!(
            members,
            [
                (true, true, true),
                (false, false, false),
                (false, false, false)
            ],
            "lld={lld}"
        );
    }
}
