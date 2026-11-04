use std::ops::ControlFlow;

#[test]
fn textrel_default_stays_unresolved_until_the_input_architecture_is_known() {
    for (options, expected) in [
        (vec![], None),
        (vec!["-z", "notext"], None),
        (vec!["--warn-textrel"], Some(true)),
        (vec!["--no-warn-textrel"], Some(false)),
        (vec!["--warn-textrel", "--no-warn-textrel"], Some(false)),
        (vec!["--no-warn-textrel", "--warn-textrel"], Some(true)),
    ] {
        let args = options.iter().copied().chain(["input.o"]);
        let ControlFlow::Continue(parsed) = bald_args::parse(args).unwrap() else { panic!("expected link") };
        assert_eq!(parsed.elf.diagnostics.warn_textrel, expected, "{options:?}");
    }
}
