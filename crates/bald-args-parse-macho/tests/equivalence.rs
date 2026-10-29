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
                    if arg == "-encryptable" {
                        // F578 now implements this flag; its emitted encryption
                        // commands have direct LLD differential coverage.
                        assert_eq!(run(false), (Ok(true), operands.to_vec(), Vec::new()));
                    } else {
                        assert_eq!(run(false), run(true), "{arg:?}, ld64={lld}, {operands:?}");
                    }
                }
            }
        }
    }
}
