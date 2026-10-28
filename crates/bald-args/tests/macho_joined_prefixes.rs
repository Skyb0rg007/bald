use bald_args::parse;
use bald_args_common::InputKind;
use std::ops::ControlFlow;

#[test]
fn native_framework_and_force_load_are_not_foreign_joined_options() {
    let ControlFlow::Continue(args) = parse(
        [
            "-arch",
            "arm64",
            "-framework",
            "Good",
            "-force_load",
            "member.a",
            "a.o",
        ]
        .into_iter(),
    )
    .unwrap() else {
        panic!("unexpected print request");
    };
    assert!(
        args.common
            .inputs
            .iter()
            .any(|input| matches!(&input.kind, InputKind::Framework(name) if name == "Good"))
    );
    assert!(args.common.inputs.iter().any(|input| input.whole_archive));
    for unknown in ["-frameworkx", "-force_loadx", "-fno-lto", "-Rpath", "-Pfoo"] {
        assert!(
            parse(["-arch", "arm64", unknown, "a.o"].into_iter()).is_err(),
            "{unknown}"
        );
    }
}
