mod frozen;

use bald_args_parse_macho::State;
use bald_args_state::ParseState;

#[test]
fn frozen_macho_membership_messages_and_operand_consumption_agree() {
    let source = include_str!("frozen/mod.rs")
        .split("pub(crate) fn handle")
        .next()
        .unwrap();
    let names = source.split('"').skip(1).step_by(2).filter(|name| {
        name.starts_with('-')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    });
    let mut mismatches = Vec::new();
    for name in names {
        // These policies changed after the frozen source. Dedicated tests below
        // check their values, exact claims, and operand consumption.
        if matches!(
            name,
            "-mcpu"
                | "-save-temps"
                | "-init_offsets"
                | "-encryptable"
                | "--no-separate-cstring-literal-sections"
                | "--separate-cstring-literal-sections"
                | "--keep-icf-stabs"
                | "--warn-thin-archive-missing-members"
                | "--slop_scale"
                | "--disable_verify"
                | "--cs-profile-generate"
                | "--cs-profile-path"
                | "--pgo-warn-mismatch"
                | "--no-pgo-warn-mismatch"
        ) {
            continue;
        }
        for arg in [
            name.to_owned(),
            format!("-{}", name),
            format!("{name}=value"),
        ] {
            for lld in [false, true] {
                for operands in [&[][..], &["one"][..], &["one", "two", "sentinel"][..]] {
                    let run = |legacy: bool| {
                        let mut state = ParseState::default();
                        state.macho.ld64_syntax = lld;
                        let mut argv = operands.iter().copied();
                        let mut view = State {
                            common: &mut state.common,
                            elf_link: &mut state.elf_link,
                            macho: &mut state.macho,
                        };
                        let result = if legacy {
                            frozen::handle(&arg, &mut argv, &mut view).and_then(|handled| {
                                if !handled {
                                    frozen::reject_misread_prefix(&arg, lld)?;
                                }
                                Ok(handled)
                            })
                        } else {
                            bald_args_parse_macho::handle(&arg, &mut argv, view)
                        };
                        (
                            result.map_err(|error| error.to_string()),
                            argv.collect::<Vec<_>>(),
                            state.macho.warnings,
                        )
                    };
                    let (current, frozen) = (run(false), run(true));
                    if current != frozen {
                        mismatches.push(format!(
                            "{arg:?}, ld64={lld}, {operands:?}: {current:?} != {frozen:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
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
                        State {
                            common: &mut state.common,
                            elf_link: &mut state.elf_link,
                            macho: &mut state.macho,
                        },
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
                State {
                    common: &mut state.common,
                    elf_link: &mut state.elf_link,
                    macho: &mut state.macho,
                },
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
                    State {
                        common: &mut state.common,
                        elf_link: &mut state.elf_link,
                        macho: &mut state.macho,
                    },
                )
                .unwrap(),
                "{flag}"
            );
            assert_eq!(operands.next(), Some("sentinel"), "{flag}");
            if flag.contains("cstring") {
                assert_eq!(
                    state.macho.separate_cstring_literals,
                    flag == "--separate-cstring-literal-sections"
                );
            }
        }
        assert!(state.macho.keep_icf_stabs);
        assert!(state.macho.warnings.is_empty());
        for values in [&[][..], &["profile", "sentinel"][..]] {
            let mut operands = values.iter().copied();
            let result = bald_args_parse_macho::handle(
                "--cs-profile-path",
                &mut operands,
                State {
                    common: &mut state.common,
                    elf_link: &mut state.elf_link,
                    macho: &mut state.macho,
                },
            );
            assert_eq!(result.is_ok(), !values.is_empty());
            if !values.is_empty() {
                assert_eq!(operands.next(), Some("sentinel"));
            }
        }
        // This handler no longer owns the slop option's rejection policy.
        for flag in ["--slop_scale", "--slop_scale=1"] {
            let mut operands = ["sentinel"].into_iter();
            assert!(
                !bald_args_parse_macho::handle(
                    flag,
                    &mut operands,
                    State {
                        common: &mut state.common,
                        elf_link: &mut state.elf_link,
                        macho: &mut state.macho,
                    },
                )
                .unwrap()
            );
            assert_eq!(operands.next(), Some("sentinel"));
        }
    }
}
