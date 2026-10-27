use std::ffi::OsStr;

use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;

fn accepted(program: &str, options: &[&str]) -> bool {
    parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    )
    .is_ok()
}

#[test]
fn section_addresses_follow_the_selected_frontend_on_every_route() {
    for flag in ["-Ttext", "-Tdata", "-Tbss", "--section-start"] {
        for value in ["-1000", "+1000", " 1000", "\t1000", "0X1000"] {
            let value = if flag == "--section-start" {
                format!(".text={value}")
            } else {
                value.into()
            };
            for options in [
                vec![format!("{flag}={value}")],
                vec![flag.into(), value.clone()],
            ] {
                let options: Vec<&str> = options.iter().map(String::as_str).collect();
                assert!(accepted("ld", &options), "{options:?}");
                assert!(!accepted("ld.lld", &options), "{options:?}");
            }
        }
        for value in [
            "1000 ",
            "1000\t",
            "\u{a0}1000",
            "1000\u{2003}",
            "1000\u{85}",
        ] {
            let value = if flag == "--section-start" {
                format!(".text={value}")
            } else {
                value.into()
            };
            for program in ["ld", "ld.lld"] {
                assert!(
                    !accepted(program, &[flag, &value]),
                    "{program} {flag} {value:?}"
                );
            }
        }
    }
    for flag in ["-Ttext", "-Tdata", "-Tbss"] {
        assert!(accepted("ld", &[&format!("{flag}=")]));
        assert!(accepted("ld", &[flag, ""]));
        assert!(!accepted("ld.lld", &[flag, ""]));
    }
    for program in ["ld", "ld.lld"] {
        assert!(!accepted(program, &["--section-start=.text="]));
    }
}

#[test]
fn gnu_segment_addresses_share_the_gnu_grammar() {
    for flag in ["-Ttext-segment", "-Trodata-segment", "-Tldata-segment"] {
        for value in ["-1000", "+1000", " 1000", "0X1000"] {
            assert!(accepted("ld", &[flag, value]));
            assert!(accepted("ld", &[&format!("{flag}={value}")]));
        }
        for value in ["1000 ", "\u{a0}1000", "1000\u{2003}"] {
            assert!(!accepted("ld", &[flag, value]));
        }
    }
}

/// GNU ld 2.44 reads an empty section or segment address as 0, as strtoul
/// does, for `-Ttext`, `-Tdata`, `-Tbss`, `-Ttext-segment`, `--image-base`,
/// `-Trodata-segment` and `-Tldata-segment`, joined or separate; only
/// `--section-start=.text=` is "missing argument(s)". LLD 23 rejects them.
#[test]
fn gnu_reads_an_empty_address_as_zero() {
    for flag in [
        "-Ttext",
        "-Tdata",
        "-Tbss",
        "-Ttext-segment",
        "--image-base",
        "-Trodata-segment",
        "-Tldata-segment",
    ] {
        let joined = format!("{flag}=");
        for options in [&[joined.as_str()][..], &[flag, ""]] {
            assert!(accepted("ld", options), "ld {options:?}");
            if matches!(flag, "-Ttext-segment" | "--image-base") {
                assert_eq!(image_base("ld", options), Some(0), "ld {options:?}");
            }
            if !flag.ends_with("-segment") {
                assert!(!accepted("ld.lld", options), "ld.lld {options:?}");
            }
        }
    }
    for program in ["ld", "ld.lld"] {
        assert!(
            !accepted(program, &["--section-start", ".text="]),
            "{program}"
        );
    }
}

#[test]
fn image_base_does_not_trim_significant_spelling() {
    for value in [
        " 4194304",
        "4194304 ",
        "\t4194304",
        "4194304\n",
        "\u{a0}4194304",
        "4194304\u{2003}",
        "\u{85}4194304",
    ] {
        assert!(!accepted("ld.lld", &["--image-base", value]));
        assert!(!accepted("ld.lld", &[&format!("--image-base={value}")]));
    }
    for value in ["4194304", "0x400000", "0X400000", "04000000", "0"] {
        assert!(accepted("ld.lld", &["--image-base", value]));
    }
}

fn image_base(program: &str, options: &[&str]) -> Option<u64> {
    match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    ) {
        Ok(std::ops::ControlFlow::Continue(args)) => args.common.image_base,
        Ok(std::ops::ControlFlow::Break(_)) | Err(_) => None,
    }
}

/// GNU ld 2.44's ELF `--image-base` is `-Ttext-segment` under another name:
/// a hexadecimal address with an optional sign and leading blanks
/// (`--image-base=16777216` is 0x16777216, not 0x1000000). ld.lld reads an
/// unsigned C integer, decimal unless prefixed, and so does a PE
/// emulation's GNU ld (`pe.em`).
#[test]
fn image_base_follows_each_frontend() {
    for (value, gnu, lld) in [
        ("1000000", Some(0x100_0000), Some(1_000_000)),
        ("16777216", Some(0x1677_7216), Some(0x100_0000)),
        ("0x1000000", Some(0x100_0000), Some(0x100_0000)),
        ("0X1000000", Some(0x100_0000), Some(0x100_0000)),
        ("010000", Some(0x1_0000), Some(0o10000)),
        ("+0x1000000", Some(0x100_0000), None),
        ("-1000", Some(0u64.wrapping_sub(0x1000)), None),
        (" 1000000", Some(0x100_0000), None),
        ("1g", None, None),
    ] {
        assert_eq!(
            image_base("ld", &["-Ttext-segment", value]),
            gnu,
            "ld -Ttext-segment {value:?}"
        );
        for options in [
            vec![format!("--image-base={value}")],
            vec!["--image-base".into(), value.into()],
        ] {
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            assert_eq!(image_base("ld", &options), gnu, "ld {options:?}");
            assert_eq!(image_base("ld.lld", &options), lld, "ld.lld {options:?}");
        }
    }
    for program in ["ld", "ld.lld", "x86_64-w64-mingw32-ld"] {
        assert_eq!(
            image_base(program, &["-m", "i386pep", "--image-base=4194304"]),
            Some(0x40_0000),
            "{program}"
        );
    }
}
