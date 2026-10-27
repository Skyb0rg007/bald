use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::ops::ControlFlow;
use std::path::Path;

#[test]
fn nested_paths_preserve_order_and_positional_input_flags() {
    let argv = [
        "/out/input.obj",
        "--as-needed",
        "/tmp/a:b.obj",
        "--whole-archive",
        "//server/lib.a",
    ];
    let parsed =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv.into_iter(), None)
            .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request")
    };
    let paths: Vec<&str> = args
        .common
        .inputs
        .iter()
        .map(|input| match &input.kind {
            InputKind::File(path) => path.as_ref(),
            InputKind::NativeFile(_)
            | InputKind::ScriptFile(_)
            | InputKind::Lib(_)
            | InputKind::Framework(_) => panic!("expected file"),
        })
        .collect();
    assert_eq!(paths, ["/out/input.obj", "/tmp/a:b.obj", "//server/lib.a"]);
    assert!(!args.common.inputs[0].as_needed);
    assert!(args.common.inputs[1].as_needed && args.common.inputs[2].whole_archive);
}

#[test]
fn slashes_in_option_values_do_not_turn_options_into_inputs() {
    let argv = [
        "/OuT:/tmp/app.exe",
        "/ExPoRt:public=/tmp/target",
        "/tmp/input.obj",
    ];
    let parsed =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv.into_iter(), None)
            .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request")
    };
    assert_eq!(args.common.output, Path::new("/tmp/app.exe"));
    assert_eq!(args.pe.exports, ["public=/tmp/target"]);
    assert_eq!(args.common.inputs.len(), 1);
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["/not-a-real-option:/tmp/value", "a.obj"].into_iter(),
            None
        )
        .is_err()
    );
}
