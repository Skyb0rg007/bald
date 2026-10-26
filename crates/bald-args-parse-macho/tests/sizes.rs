use bald_args_macho::MachoArgs;
use bald_args_state::{CommonState, ElfLinkState};

fn parse(option: &str, value: &str) -> anyhow::Result<MachoArgs> {
    let mut common = CommonState::default();
    let mut elf_link = ElfLinkState::default();
    let mut macho = MachoArgs::default();
    bald_args_parse_macho::handle(
        option,
        &mut [value].into_iter(),
        bald_args_parse_macho::State {
            common: &mut common,
            elf_link: &mut elf_link,
            macho: &mut macho,
        },
    )?;
    Ok(macho)
}

#[test]
fn header_and_pagezero_sizes_preserve_signed_hexadecimal_bit_patterns() {
    for option in ["-headerpad", "-pagezero_size"] {
        for (value, expected) in [
            ("-0", 0),
            ("-00", 0),
            ("0x-0", 0),
            ("0X-0", 0),
            ("-1", u64::MAX),
            ("0x-1", u64::MAX),
            ("-8000000000000000", 1 << 63),
            ("0X-8000000000000000", 1 << 63),
            ("7fffffffffffffff", i64::MAX as u64),
        ] {
            let args = parse(option, value).unwrap();
            assert_eq!(
                if option == "-headerpad" {
                    args.headerpad
                } else {
                    args.pagezero_size
                },
                Some(expected),
                "{option} {value}"
            );
        }
        for value in [
            "8000000000000000",
            "ffffffffffffffff",
            "-8000000000000001",
            "-ffffffffffffffff",
            "-0x0",
            "-0X0",
            "-0x1",
            "+0",
            "0x+0",
            "--0",
            "-+0",
            "-",
            "0x-",
            "- 0",
            "-0 ",
        ] {
            assert!(parse(option, value).is_err(), "{option} {value}");
        }
    }
}

#[test]
fn stack_size_preserves_its_separate_unsigned_policy() {
    assert_eq!(parse("-stack_size", "+10").unwrap().stack_size, Some(16));
    assert_eq!(
        parse("-stack_size", "ffffffffffffffff").unwrap().stack_size,
        Some(u64::MAX)
    );
    assert!(parse("-stack_size", "-0").is_err());
}
