use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse<'a>(program: &str, args: &'a [&'a str]) -> anyhow::Result<Args<'a>> {
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        args.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    )?
    else {
        panic!("unexpected print request")
    };
    Ok(args)
}

#[test]
fn mingw_version_grammar_follows_the_selected_frontend() {
    for (value, gnu, lld) in [
        ("010", 8, 10),
        ("65536", 0, 0),
        ("65537", 1, 1),
        ("4294967295", 65535, 65535),
    ] {
        for (program, expected) in [("ld", gnu), ("ld.lld", lld)] {
            for option in [
                "--major-os-version",
                "--minor-os-version",
                "--major-subsystem-version",
                "--minor-subsystem-version",
            ] {
                let options = ["-m", "i386pep", option, value];
                let args = parse(program, &options).unwrap();
                let actual = match option {
                    "--major-os-version" => args.pe.os_version.0,
                    "--minor-os-version" => args.pe.os_version.1,
                    "--major-subsystem-version" => args.pe.subsystem_version.0,
                    _ => args.pe.subsystem_version.1,
                };
                assert_eq!(actual, expected, "{program} {option} {value}");
            }
        }
    }
    for value in ["+7", " 7", "0x10", "-1"] {
        assert!(parse("ld", &["-m", "i386pep", "--major-os-version", value]).is_ok());
        assert!(parse("ld.lld", &["-m", "i386pep", "--major-os-version", value]).is_err());
    }
    // Both LLD 18 and pinned LLD 23 accept but ignore these MinGW options.
    let args = parse(
        "ld.lld",
        &[
            "-m",
            "i386pep",
            "--major-image-version=junk",
            "--minor-image-version=65537",
        ],
    )
    .unwrap();
    assert_eq!(args.pe.image_version, (0, 0));
    assert_eq!(
        parse("ld", &["-m", "i386pep", "--major-image-version=65537"])
            .unwrap()
            .pe
            .image_version
            .0,
        1
    );
}

#[test]
fn repeated_mingw_options_reset_only_the_lld_omitted_fields() {
    for (program, commit, version) in [("ld", 0x2000, (6, 1)), ("ld.lld", 0x1000, (6, 0))] {
        let args = parse(
            program,
            &[
                "-m",
                "i386pep",
                "--stack=0x200000,0x2000",
                "--stack=0x300000",
                "--heap=0x200000,0x2000",
                "--heap=0x300000",
                "--subsystem=console:6.1",
                "--subsystem=windows",
            ],
        )
        .unwrap();
        assert_eq!(
            (args.pe.stack_reserve, args.pe.stack_commit),
            (0x300000, commit)
        );
        assert_eq!(
            (args.pe.heap_reserve, args.pe.heap_commit),
            (0x300000, commit)
        );
        assert_eq!(args.pe.subsystem_version, version, "{program}");
    }
    assert_eq!(
        parse("ld.lld", &["-m", "i386pep", "--subsystem=console:010.1"])
            .unwrap()
            .pe
            .subsystem_version,
        (10, 1)
    );
}

#[test]
fn mingw_numbers_preserve_native_whitespace_and_sign_rules() {
    for option in [
        "--stack",
        "--heap",
        "--file-alignment",
        "--section-alignment",
        "--major-os-version",
        "--image-base",
    ] {
        for value in ["512 ", "512\t", "\u{a0}512", "512\u{2003}"] {
            for program in ["ld", "ld.lld"] {
                assert!(
                    parse(program, &[option, value, "-m", "i386pep"]).is_err()
                        == (program == "ld.lld"
                            || matches!(option, "--stack" | "--heap")
                            || value.starts_with('\u{a0}')),
                    "{program} {option} {value:?}"
                );
            }
        }
        for value in ["+512", " 512", "\t512"] {
            assert!(
                parse("ld", &[option, value, "-m", "i386pep"]).is_ok(),
                "{option} {value:?}"
            );
            assert!(
                parse("ld.lld", &[option, value, "-m", "i386pep"]).is_err(),
                "{option} {value:?}"
            );
        }
    }
}

#[test]
fn lld_link_versions_read_decimal_u32_before_narrowing() {
    for option in ["/version:", "/osversion:", "/subsystem:console,"] {
        for (value, expected) in [
            ("65536.2", (0, 2)),
            ("4294967295.4294967295", (65535, 65535)),
            ("3.", (3, 0)),
            ("010.1", (10, 1)),
        ] {
            let joined = format!("{option}{value}");
            let options = [joined.as_str()];
            let args = parse("lld-link", &options).unwrap();
            let actual = if option == "/version:" {
                args.pe.image_version
            } else if option == "/osversion:" {
                args.pe.os_version
            } else {
                args.pe.subsystem_version
            };
            assert_eq!(actual, expected, "{joined}");
        }
        for value in ["+1.2", "-1.2", "4294967296.0", "1.+2", ".2", "1.2 "] {
            assert!(
                parse("lld-link", &[&format!("{option}{value}")]).is_err(),
                "{option}{value}"
            );
        }
    }
}
