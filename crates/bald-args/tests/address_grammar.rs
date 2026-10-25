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
