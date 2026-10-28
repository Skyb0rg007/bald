use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

fn accepts(flags: &[&str]) -> bool {
    parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        flags.iter().copied().chain(["-arch", "x86_64", "a.o"]),
        Some(OsStr::new("ld64.lld")),
    )
    .is_ok()
}

#[test]
fn implemented_hex_sizes_reject_plus_padding_and_overflow() {
    for option in ["-headerpad", "-pagezero_size"] {
        for value in ["0", "20", "0x20", "0X20", "7fffffffffffffff", "-0", "0x-0"] {
            assert!(accepts(&[option, value]), "{option} {value}");
        }
        for value in [
            "+20",
            "0x+20",
            " 20",
            "20 ",
            "\u{a0}20",
            "",
            "0x",
            "10000000000000000",
            "8000000000000000",
            "ffffffffffffffff",
            "-8000000000000001",
            "-0x0",
        ] {
            assert!(!accepts(&[option, value]), "{option} {value}");
        }
    }
}

#[test]
fn section_alignment_is_a_nonzero_unsigned_32_bit_power_of_two() {
    for section in ["__text", "__absent"] {
        for value in ["1", "10", "0x10", "0X10", "80000000"] {
            assert!(
                accepts(&["-sectalign", "__TEXT", section, value]),
                "{value}"
            );
        }
        for value in [
            "+10",
            "0x+10",
            "-10",
            "0",
            "3",
            "ffffffff",
            "100000000",
            "10000000000",
        ] {
            assert!(
                !accepts(&["-sectalign", "__TEXT", section, value]),
                "{value}"
            );
        }
    }
    // Invalid earlier requests are diagnosed even when followed by valid ones.
    assert!(!accepts(&[
        "-sectalign",
        "__TEXT",
        "__absent",
        "100000000",
        "-sectalign",
        "__TEXT",
        "__absent",
        "10"
    ]));
}

#[test]
fn stack_size_keeps_its_existing_sign_policy() {
    assert!(accepts(&["-stack_size", "+1000"]));
}
