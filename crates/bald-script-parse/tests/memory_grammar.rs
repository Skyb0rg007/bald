use bald_script_parse::parse_linking_for;

#[test]
fn memory_fields_are_ordered_unique_and_frontend_separated() {
    for lld in [false, true] {
        for included in [false, true] {
            for (fields, valid) in [
                ("ORIGIN = 0x400000, LENGTH = 4096", true),
                ("org = 0x400000, len = 4096", true),
                ("o = 0x400000, l = 4096", true),
                ("ORIGIN = 0x400000 LENGTH = 4096", !lld),
                ("LENGTH = 4096, ORIGIN = 0x400000", false),
                ("ORIGIN = 1, ORIGIN = 0x400000, LENGTH = 4096", false),
                ("ORIGIN = 0x400000, LENGTH = 4096, LENGTH = 8192", false),
                ("ORIGIN = 0x400000,, LENGTH = 4096", false),
                (", ORIGIN = 0x400000, LENGTH = 4096", false),
                ("ORIGIN = 0x400000", false),
                ("LENGTH = 4096", false),
            ] {
                let declaration = format!("MEMORY {{ RAM : {fields} }}");
                let load = |_: &std::path::Path| Ok(declaration.as_bytes().to_vec());
                let source = if included {
                    "INCLUDE child.ld"
                } else {
                    &declaration
                };
                assert_eq!(
                    parse_linking_for(source, Some(&load), false, lld).is_ok(),
                    valid,
                    "lld={lld}, include={included}, {fields}"
                );
            }
        }
    }
}
