use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::LinkArgs;
use bald_input::expand_inputs_with_stats;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn gnu_partial_positional_common_can_follow_a_description_before_allocation() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("common.ld");
    let second = directory.path().join("second.ld");
    let empty = directory.path().join("empty.ld");
    std::fs::write(
        &script,
        "SECTIONS { .to : { *(COMMON) } .renamed : { *(.text) } }",
    )
    .unwrap();
    std::fs::write(&second, "SECTIONS { .other : { *(.other) } }").unwrap();
    std::fs::write(&empty, "").unwrap();
    for partial in [false, true] {
        for repeated in [false, true] {
            let mut options = Vec::new();
            if partial {
                options.extend(["-r".to_owned(), "-d".to_owned()]);
            }
            options.push(script.to_str().unwrap().to_owned());
            if repeated {
                options.push(second.to_str().unwrap().to_owned());
            }
            options.push(empty.to_str().unwrap().to_owned());
            let args = match parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.iter().map(String::as_str),
                Some(OsStr::new("ld")),
            )
            .unwrap()
            {
                ControlFlow::Continue(args) => args,
                ControlFlow::Break(_) => panic!("unexpected informational option"),
            };
            let storage = LinkStorage::new();
            let context = InputContext::new(&storage, Default::default(), false, false, None);
            let mut expanded = expand_inputs_with_stats(
                &context,
                &args.common.inputs,
                &args.common.lib_dirs,
                false,
            )
            .unwrap();
            let (_, elf) = bald_args_script::implicit_script_args(
                &LinkArgs {
                    common: &args.common,
                    elf: &args.elf,
                },
                &mut expanded.scripts,
            )
            .unwrap()
            .unwrap();
            let sections = elf.script.script_sections.as_ref().unwrap();
            assert_eq!(sections.common_place().is_some(), partial);
            assert!(sections.place("", b".text", 6).is_none());
        }
    }
}
