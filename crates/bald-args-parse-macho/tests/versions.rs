use bald_args_macho::MachoArgs;
use bald_args_state::{CommonState, ElfLinkState};

fn parse(args: &[&str]) -> anyhow::Result<MachoArgs> {
    let mut common = CommonState::default();
    let mut elf_link = ElfLinkState::default();
    let mut macho = MachoArgs::default();
    let mut argv = args.iter().copied();
    while let Some(arg) = argv.next() {
        assert!(bald_args_parse_macho::handle(
            arg,
            &mut argv,
            bald_args_parse_macho::State { common: &mut common, elf_link: &mut elf_link, macho: &mut macho },
        )?);
    }
    Ok(macho)
}

#[test]
fn dylib_aliases_preserve_sparse_versions_and_reject_signs() {
    for flag in ["-current_version", "-dylib_current_version", "-compatibility_version", "-dylib_compatibility_version"]
    {
        let state = parse(&[flag, "1..3"]).unwrap();
        assert_eq!(
            if flag.contains("compatibility") { state.compatibility_version } else { state.current_version },
            Some(0x10300)
        );
        for bad in ["", ".", "..", "+1", "1.+2", "1.2.+3"] {
            let error = parse(&[flag, bad]).err().unwrap();
            assert!(format!("{error:#}").contains(flag), "{flag} {bad}");
        }
    }
}

#[test]
fn all_deployment_consumers_use_component_boundaries() {
    for flag in [
        "-macos_version_min",
        "-macosx_version_min",
        "-ios_version_min",
        "-iphoneos_version_min",
        "-tvos_version_min",
        "-watchos_version_min",
        "-bridgeos_version_min",
        "-maccatalyst_version_min",
        "-iosmac_version_min",
        "-uikitformac_version_min",
        "-ios_simulator_version_min",
        "-tvos_simulator_version_min",
        "-watchos_simulator_version_min",
        "-driverkit_version_min",
        "-sdk_version",
    ] {
        assert!(parse(&[flag, "11.2.3"]).is_ok(), "{flag}");
        for bad in ["", ".11", "11.", "11..2", "+11", "11.+2"] {
            let error = parse(&[flag, bad]).err().unwrap();
            assert!(format!("{error:#}").contains(flag), "{flag} {bad}");
        }
    }
    assert_eq!(
        parse(&["-platform_version", "macos", "11.2.3", "12.3.4"]).unwrap().platform_version,
        (1, 0xb0203, 0xc0304)
    );
    for bad in ["", ".11", "11.", "11..2", "+11"] {
        assert!(parse(&["-platform_version", "macos", bad, "12"]).is_err());
        assert!(parse(&["-platform_version", "macos", "11", bad]).is_err());
    }
    // Explicit modern platform fields still supersede legacy SDK/minimum fields.
    assert_eq!(
        parse(&[
            "-sdk_version",
            "12.1",
            "-macos_version_min",
            "11.2",
            "-platform_version",
            "macos",
            "13.2",
            "14.3",
            "-sdk_version",
            "15.4",
        ])
        .unwrap()
        .platform_version,
        (1, 0xd0200, 0xe0300)
    );
}

#[test]
fn sdk_version_rejects_both_zippered_argument_orders() {
    for args in [
        vec!["-macos_version_min", "13", "-maccatalyst_version_min", "16", "-sdk_version", "14"],
        vec!["-sdk_version", "14", "-macos_version_min", "13", "-maccatalyst_version_min", "16"],
    ] {
        assert!(parse(&args).err().expect("zippered SDK must be rejected").to_string().contains("zippered"));
    }
}
