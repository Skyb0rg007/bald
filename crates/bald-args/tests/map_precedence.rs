use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

#[test]
fn map_destinations_follow_the_driver_precedence_in_every_spelling() {
    for (program, lld) in [("ld.bfd", false), ("bald", true), ("ld", true), ("ld.lld", true)] {
        for file in [
            vec!["-Map", "selected.map"],
            vec!["--Map", "selected.map"],
            vec!["-Map=selected.map"],
            vec!["--Map=selected.map"],
        ] {
            for print in ["-M", "--print-map"] {
                for file_last in [false, true] {
                    let options =
                        if file_last { [&[print][..], &file[..]].concat() } else { [&file[..], &[print][..]].concat() };
                    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                        &Diagnostics::default(),
                        options.iter().copied().chain(["input.o"]),
                        Some(OsStr::new(program)),
                    )
                    .unwrap() else {
                        panic!("unexpected print request")
                    };
                    let file_wins = !lld && file_last;
                    assert_eq!(
                        args.common.map_file.as_deref(),
                        file_wins.then_some(Path::new("selected.map")),
                        "{program} {options:?}"
                    );
                    assert_eq!(args.elf.diagnostics.print_map, !file_wins, "{program} {options:?}");
                }
            }
        }
    }
}

#[test]
fn an_empty_map_destination_can_cancel_gnu_stdout_but_not_llvm_stdout() {
    for (driver, lld) in [("ld.bfd", false), ("ld.lld", true)] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--print-map", "--Map=", "input.o"].into_iter(),
            Some(OsStr::new(driver)),
        )
        .unwrap() else {
            panic!("unexpected print request")
        };
        assert!(args.common.map_file.is_none());
        assert_eq!(args.elf.diagnostics.print_map, lld);
    }
}
