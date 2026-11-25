use bald_args_parse_macho::State;
use bald_args_state::ParseState;

fn run<'a>(arg: &str, operands: &[&'a str], ld64_syntax: bool) -> (Result<bool, String>, Vec<&'a str>, Vec<String>) {
    let mut state = ParseState::default();
    state.macho.ld64_syntax = ld64_syntax;
    let mut argv = operands.iter().copied();
    let view = State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho };
    let result = bald_args_parse_macho::handle(arg, &mut argv, view).map_err(|error| error.to_string());
    (result, argv.collect(), state.macho.warnings)
}

#[test]
fn refused_ignored_and_already_done_options_keep_their_contracts() {
    let operands = ["one", "two", "sentinel"];
    let (result, rest, warnings) = run("-interposable", &operands, true);
    assert_eq!(
        result,
        Err("option -interposable is not supported by bald: calls between an image's own globals are not routed \
             through stubs"
            .into())
    );
    assert_eq!((rest.len(), warnings.len()), (3, 0));
    // Outside an ld64 command line the refusal does not apply.
    assert_eq!(run("-interposable", &operands, false).0, Ok(false));
    assert_eq!(
        run("-sectobjectsymbols", &operands, true),
        (Ok(true), vec!["sentinel"], vec!["option -sectobjectsymbols is ignored by bald: it is obsolete".to_owned()])
    );
    assert!(run("-sectobjectsymbols", &["one"], true).0.is_err());
    assert_eq!(run("-reproducible", &operands, true), (Ok(true), operands.to_vec(), Vec::new()));
    // In a GNU command line `-ld_classic` is `-l d_classic`.
    assert_eq!(run("-ld_classic", &operands, true).0, Ok(true));
    assert_eq!(run("-ld_classic", &operands, false).0, Ok(false));
    // An unknown ld64 option is not misread as a GNU joined-value prefix.
    assert_eq!(run("-bogus", &operands, true).0, Err("unknown flag: -bogus".into()));
    assert_eq!(run("-bogus", &operands, false).0, Ok(false));
}

#[test]
fn encryption_options_preserve_operands_and_last_value() {
    for ld64_syntax in [false, true] {
        for (flags, expected) in [
            (&["-encryptable"][..], true),
            (&["-no_encryption"][..], false),
            (&["-no_encryption", "-encryptable"][..], true),
            (&["-encryptable", "-no_encryption"][..], false),
        ] {
            let mut state = ParseState::default();
            state.macho.ld64_syntax = ld64_syntax;
            for flag in flags {
                let mut operands = ["sentinel"].into_iter();
                assert!(
                    bald_args_parse_macho::handle(
                        flag,
                        &mut operands,
                        State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
                    )
                    .unwrap()
                );
                assert_eq!(operands.next(), Some("sentinel"));
            }
            assert_eq!(state.macho.encryptable, Some(expected));
            assert!(state.macho.warnings.is_empty());
        }
        for flag in ["-encryptable=value", "--encryptable", "--encryptable=value"] {
            let mut state = ParseState::default();
            state.macho.ld64_syntax = ld64_syntax;
            let mut operands = ["sentinel"].into_iter();
            let result = bald_args_parse_macho::handle(
                flag,
                &mut operands,
                State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
            );
            assert!(!matches!(result, Ok(true)), "{flag}");
            assert_eq!(state.macho.encryptable, None);
            assert_eq!(operands.next(), Some("sentinel"));
        }
    }
}

#[test]
fn current_llvm_policies_preserve_values_and_operand_consumption() {
    for ld64_syntax in [false, true] {
        let mut state = ParseState::default();
        state.macho.ld64_syntax = ld64_syntax;
        for flag in [
            "--separate-cstring-literal-sections",
            "--no-separate-cstring-literal-sections",
            "--keep-icf-stabs",
            "--disable_verify",
            "--cs-profile-generate",
            "--pgo-warn-mismatch",
            "--no-pgo-warn-mismatch",
            "--warn-thin-archive-missing-members",
            "--cs-profile-path=profile",
        ] {
            let mut operands = ["sentinel"].into_iter();
            assert!(
                bald_args_parse_macho::handle(
                    flag,
                    &mut operands,
                    State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
                )
                .unwrap(),
                "{flag}"
            );
            assert_eq!(operands.next(), Some("sentinel"), "{flag}");
            if flag.contains("cstring") {
                assert_eq!(state.macho.separate_cstring_literals, flag == "--separate-cstring-literal-sections");
            }
        }
        assert!(state.macho.keep_icf_stabs);
        assert!(state.macho.warnings.is_empty());
        for values in [&[][..], &["profile", "sentinel"][..]] {
            let mut operands = values.iter().copied();
            let result = bald_args_parse_macho::handle(
                "--cs-profile-path",
                &mut operands,
                State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
            );
            assert_eq!(result.is_ok(), !values.is_empty());
            if !values.is_empty() {
                assert_eq!(operands.next(), Some("sentinel"));
            }
        }
        // The slop option accepts only its joined spelling.
        {
            let flag = "--slop_scale";
            let mut operands = ["sentinel"].into_iter();
            assert!(
                !bald_args_parse_macho::handle(
                    flag,
                    &mut operands,
                    State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
                )
                .unwrap()
            );
            assert_eq!(operands.next(), Some("sentinel"));
        }
    }
}

#[test]
fn selector_stub_options_preserve_operands_and_last_value() {
    for (flags, small) in [
        (&["-objc_stubs_small"][..], true),
        (&["-objc_stubs_fast", "-objc_stubs_small"][..], true),
        (&["-objc_stubs_small", "-objc_stubs_fast"][..], false),
    ] {
        let mut state = ParseState::default();
        for flag in flags {
            let mut operands = ["sentinel"].into_iter();
            assert!(
                bald_args_parse_macho::handle(
                    flag,
                    &mut operands,
                    State { common: &mut state.common, elf_link: &mut state.elf_link, macho: &mut state.macho },
                )
                .unwrap()
            );
            assert_eq!(operands.next(), Some("sentinel"));
        }
        assert_eq!(state.macho.objc_stubs_small, small);
    }
}
