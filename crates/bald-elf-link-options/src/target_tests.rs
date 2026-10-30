use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;

#[test]
fn architecture_options_are_validated_after_target_selection() {
    use bald_args_diagnostics::Diagnostics;
    use std::ffi::OsStr;
    use std::ops::ControlFlow;
    for (option, arch) in [
        ("--fix-cortex-a8", Arch::Arm),
        ("--fix-cortex-a53-843419", Arch::Aarch64),
        ("--cmse-implib", Arch::Arm),
        ("--relax-gp", Arch::Riscv64),
        ("--toc-optimize", Arch::Ppc64),
        ("--pcrel-optimize", Arch::Ppc64),
    ] {
        let diagnostics = Diagnostics::default();
        let ControlFlow::Continue(args) = bald_args::parse_with_diagnostics_and_program(
            &diagnostics,
            [option, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .unwrap() else {
            panic!("expected arguments");
        };
        let args = LinkArgs {
            common: &args.common,
            elf: &args.elf,
        };
        assert!(
            super::validate_target_options(&args, arch, &diagnostics).is_ok(),
            "{option}"
        );
        assert!(
            super::validate_target_options(&args, Arch::X86_64, &diagnostics).is_err(),
            "{option}"
        );
    }
    for option in [
        "force-bti",
        "pac-plt",
        "pauth-report=warning",
        "bti-report=warning",
        "gcs=always",
        "gcs-report=warning",
    ] {
        for program in ["ld", "ld.lld"] {
            let diagnostics = Diagnostics::default();
            let ControlFlow::Continue(mut args) = bald_args::parse_with_diagnostics_and_program(
                &diagnostics,
                ["-z", option, "input.o"].into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("expected arguments");
            };
            args.elf.linking.ld_lld = program == "ld.lld";
            let args = LinkArgs {
                common: &args.common,
                elf: &args.elf,
            };
            assert!(super::validate_target_options(&args, Arch::Aarch64, &diagnostics).is_ok());
            let unsupported = super::validate_target_options(&args, Arch::X86_64, &diagnostics);
            assert_eq!(
                unsupported.is_err(),
                program == "ld.lld",
                "{program} {option}"
            );
            assert_eq!(diagnostics.warnings(), u64::from(program == "ld"));
        }
    }
}

#[test]
fn audit_lists_deduplicate_gnu_names_in_encounter_order() {
    let arguments = vec!["a:b:a".to_owned(), "b:c".to_owned()];
    assert_eq!(
        super::audit_names(&arguments, false).as_deref(),
        Some("a:b:c")
    );
    assert_eq!(
        super::audit_names(&arguments, true).as_deref(),
        Some("a:b:a:b:c")
    );
    assert_eq!(super::audit_names(&[], false), None);
}
