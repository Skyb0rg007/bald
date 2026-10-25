use bald_args_macho::MachoArgs;
use bald_args_state::{CommonState, ElfLinkState};

fn parse(args: &[&str]) -> Result<MachoArgs, String> {
    let mut common = CommonState::default();
    let mut elf_link = ElfLinkState::default();
    let mut macho = MachoArgs::default();
    let mut argv = args.iter().copied();
    while let Some(arg) = argv.next() {
        bald_args_parse_macho::handle(
            arg,
            &mut argv,
            bald_args_parse_macho::State {
                common: &mut common,
                elf_link: &mut elf_link,
                macho: &mut macho,
            },
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(macho)
}

#[test]
fn explicit_export_prohibition_retains_provenance() {
    for args in [
        vec!["-no_exported_symbols", "-exported_symbol", "_foo"],
        vec!["-exported_symbol", "_foo", "-no_exported_symbols"],
        vec!["-no_exported_symbols", "-exported_symbol", ""],
        vec!["-exported_symbol", "", "-no_exported_symbols"],
    ] {
        assert!(parse(&args).err().unwrap().contains("cannot use both"));
    }
    let state = parse(&["-no_exported_symbols", "-no_exported_symbols"]).unwrap();
    assert!(state.no_exported_symbols);
    assert!(state.exported_symbols.unwrap().is_empty());
}

#[test]
fn invalid_patterns_fail_before_becoming_policy() {
    for flag in ["-exported_symbol", "-unexported_symbol"] {
        for pattern in ["_f[", "_f[]", "_f[z-a]"] {
            assert!(
                parse(&[flag, pattern])
                    .err()
                    .unwrap()
                    .contains("invalid symbol-name pattern")
            );
        }
        for pattern in [r"_f\oo", "_f[[]", "_f[a-z]", "_f[!a]"] {
            parse(&[flag, pattern]).unwrap();
        }
    }
}

#[test]
fn final_target_filter_retains_object_constraints_and_bytes() {
    let dir = std::env::temp_dir().join(format!("bald-round2-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("order");
    std::fs::write(
        &file,
        b"x86_64:lib.a(member.o):_local\xff\narm64:a.o:_wrong\n",
    )
    .unwrap();
    let state = parse(&["-order_file", file.to_str().unwrap(), "-arch", "x86_64"]).unwrap();
    let names = state.order_for_arch("x86_64").unwrap();
    assert_eq!(names[0].as_bytes(), b"lib.a(member.o):_local\xff");
    std::fs::remove_dir_all(dir).unwrap();
}
