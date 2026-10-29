mod frozen;

use bald_args_parse_macho::State;
use bald_args_state::ParseState;

type Outcome<'a> = (Result<bool, String>, Vec<&'a str>, Vec<String>);

// Encryption/F602/F603 changed these dispatch contracts after the frozen parser.
// This models this module's membership/consumption; emitted behavior and valid
// spellings have separate primary-linker tests in test-correctness-f578-macho.py.
// Whole-driver spelling validation runs before this module: joined booleans
// rejected there are not CLI acceptance promises of this internal model.
fn current_model<'a>(name: &str, arg: &str, operands: &[&'a str]) -> Option<Outcome<'a>> {
    let unchanged_operands = |handled| (Ok(handled), operands.to_vec(), Vec::new());
    match name {
        "-encryptable" if arg == name => Some(unchanged_operands(true)),
        "-encryptable" if arg == "--encryptable" => Some(unchanged_operands(false)),
        "--slop_scale" => Some(unchanged_operands(false)),
        "--no-separate-cstring-literal-sections"
        | "--separate-cstring-literal-sections"
        | "--keep-icf-stabs"
        | "--warn-thin-archive-missing-members"
        | "--disable_verify"
        | "--cs-profile-generate"
        | "--pgo-warn-mismatch"
        | "--no-pgo-warn-mismatch" => Some(unchanged_operands(
            arg == name || arg == format!("{name}=value"),
        )),
        "--cs-profile-path" if arg == name => Some(match operands.split_first() {
            Some((_, remaining)) => (Ok(true), remaining.to_vec(), Vec::new()),
            None => (
                Err("--cs-profile-path requires an argument".into()),
                Vec::new(),
                Vec::new(),
            ),
        }),
        "--cs-profile-path" => Some(unchanged_operands(arg == "--cs-profile-path=value")),
        _ => None,
    }
}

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
    for name in names {
        if matches!(name, "-mcpu" | "-save-temps" | "-init_offsets") {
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
                    let expected = current_model(name, &arg, operands).unwrap_or_else(|| run(true));
                    assert_eq!(run(false), expected, "{arg:?}, ld64={lld}, {operands:?}");
                }
            }
        }
    }
}
