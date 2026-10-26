use bald_script_parse::parse_with;

#[test]
fn shared_include_state_preserves_user_definitions_before_and_after_generated_names() {
    let group =
        b"SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one.a { BYTE(1) } .onea { BYTE(2) } } }";
    for user_first in [false, true] {
        let loader = |_: &std::path::Path| Ok(group.to_vec());
        let user = "PROVIDE_HIDDEN(__load_start_onea = 99);";
        let text = if user_first {
            format!("{user} INCLUDE group.ld")
        } else {
            format!("INCLUDE group.ld {user}")
        };
        let sections = parse_with(&text, Some(&loader)).unwrap().sections.unwrap();
        for script in [&sections, &sections.clone()] {
            let choices: Vec<_> = script
                .effective_assignments()
                .filter(|a| a.name == "__load_start_onea")
                .collect();
            assert_eq!(choices.len(), 1);
            assert!(!choices[0].overlay_boundary);
            assert!(choices[0].provide && choices[0].hidden);
        }
    }
}
