use bald_script::parse_linking_for;
use bald_script_expr::Expr;
use bald_script_sections::Command;

#[test]
fn overlay_headers_follow_each_frontends_order_and_cardinality() {
    let valid = ["", "AT(0x9000)", "NOCROSSREFS", "NOCROSSREFS AT(0x9000)"];
    let gnu_only = [
        "SUBALIGN(4)",
        "AT(0x9000) SUBALIGN(4)",
        "NOCROSSREFS AT(0x9000) SUBALIGN(4)",
    ];
    let invalid = [
        "AT(1) AT(1)",
        "AT(1) AT(2)",
        "SUBALIGN(4) SUBALIGN(4)",
        "SUBALIGN(4) SUBALIGN(8)",
        "NOCROSSREFS NOCROSSREFS",
        "AT(1) NOCROSSREFS",
        "SUBALIGN(4) AT(1)",
        "SUBALIGN(4) NOCROSSREFS",
    ];
    for lld in [false, true] {
        for (options, expected) in valid
            .iter()
            .map(|s| (*s, true))
            .chain(gnu_only.iter().map(|s| (*s, !lld)))
            .chain(invalid.iter().map(|s| (*s, false)))
        {
            let text = format!("SECTIONS {{ OVERLAY 0x5000 : {options} {{ .a {{ BYTE(1) }} }} }}");
            assert_eq!(
                parse_linking_for(&text, None, false, lld).is_ok(),
                expected,
                "lld={lld}: {options}"
            );
        }
        for body in ["; .a {}", ".a {} ;", ".a {} ; .b {}"] {
            let text = format!("SECTIONS {{ OVERLAY 0x5000 : {{ {body} }} }}");
            assert!(parse_linking_for(&text, None, false, lld).is_err());
        }
    }
}

#[test]
fn empty_overlays_preserve_frontend_dot_without_synthesizing_a_section() {
    for lld in [false, true] {
        for options in ["", "AT(0x9000)", "NOCROSSREFS AT(0x9000)"] {
            let text = format!("SECTIONS {{ OVERLAY 0x5000 : {options} {{}} after = .; }}");
            let script = parse_linking_for(&text, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            assert_eq!(sections.names().count(), 0);
            let commands = &sections.commands();
            let dot = commands.iter().find_map(|command| match command {
                Command::Assign(assign) if assign.name == "." => Some(&assign.expr),
                Command::Assign(_)
                | Command::Output(_)
                | Command::Discard(_)
                | Command::Assert(..) => None,
            });
            assert_eq!(dot, lld.then_some(&Expr::Num(0x5000)));
        }
    }
}

#[test]
fn overlay_load_boundary_provides_are_gnu_only() {
    for lld in [false, true] {
        let script = parse_linking_for(
            "SECTIONS { OVERLAY 0x5000 : AT(0x9000) { .one {} .two {} } }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = script.sections.unwrap();
        let symbols: Vec<_> = sections
            .symbols()
            .iter()
            .map(|(name, provide, _)| {
                assert!(*provide);
                *name
            })
            .collect();
        assert_eq!(
            symbols,
            if lld {
                vec![]
            } else {
                // Emission follows member order; typed provenance separately
                // selects the last generated sanitized-name collision.
                vec![
                    b"__load_start_one".as_slice(),
                    b"__load_stop_one".as_slice(),
                    b"__load_start_two".as_slice(),
                    b"__load_stop_two".as_slice(),
                ]
            }
        );
    }
}

#[test]
fn overlay_trailers_preserve_frontend_support_and_header_load_address() {
    for lld in [false, true] {
        for members in ["", ".one { BYTE(1) }"] {
            for (at, trailer, expected) in [
                ("", ">RAM", true),
                ("AT(0x9000)", ">RAM", true),
                ("", "AT>ROM", !lld),
                ("", ">RAM AT>ROM", !lld),
                ("", ":text", !lld),
                ("", "=0x90", !lld),
                ("AT(0x9000)", "AT>ROM", false),
            ] {
                let text = format!(
                    "PHDRS {{ text PT_LOAD; }} SECTIONS {{ OVERLAY 0x5000 : {at} {{ {members} }} {trailer} }}"
                );
                assert_eq!(
                    parse_linking_for(&text, None, false, lld).is_ok(),
                    expected,
                    "lld={lld}: {at} {trailer}"
                );
            }
        }
    }
}

#[test]
fn overlay_member_phdrs_are_shared_but_fills_and_commas_are_gnu_only() {
    for lld in [false, true] {
        for (body, gnu_only) in [
            (".one {BYTE(1)} :text", false),
            (".one {BYTE(1)} =0x90", true),
            (".one {BYTE(1)}, .two {BYTE(2)}", true),
        ] {
            let text = format!("PHDRS {{text PT_LOAD;}} SECTIONS {{OVERLAY 0x5000 : {{{body}}}}}");
            assert_eq!(
                parse_linking_for(&text, None, false, lld).is_ok(),
                !gnu_only || !lld
            );
        }
    }
}

#[test]
fn sanitized_overlay_load_symbol_collisions_keep_the_last_members_ownership() {
    let script = parse_linking_for(
        "SECTIONS { OVERLAY 0x5000 : AT(0x9000) { .o.ne { BYTE(1) } .one { BYTE(2) } } }",
        None,
        false,
        false,
    )
    .unwrap();
    let sections = script.sections.unwrap();
    let start = sections
        .effective_assignments()
        .find(|assign| assign.name == "__load_start_one")
        .unwrap();
    assert_eq!(start.expr, Expr::LoadAddr(".one".into()));
}
