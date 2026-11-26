use bald_wasm_args::parse;
use bald_wasm_options::{Options, OutputKind, Threading, Unresolved};

fn options(args: &[&str]) -> Options {
    parse(args, false).unwrap().unwrap().0
}

#[test]
fn output_kind_follows_r_shared_and_pie() {
    for (flags, kind) in [
        (&[][..], OutputKind::Executable),
        (&["--pie"][..], OutputKind::Pie),
        (&["--pie", "--no-pie"][..], OutputKind::Executable),
        (&["--shared"][..], OutputKind::Shared),
        (&["-r"][..], OutputKind::Relocatable),
        (&["--shared", "-r"][..], OutputKind::RelocatableShared),
    ] {
        let mut args = vec!["-o", "out.wasm", "in.o", "--no-gc-sections"];
        args.extend_from_slice(flags);
        assert_eq!(options(&args).output_kind, kind, "{flags:?}");
    }
    for flags in [["--shared", "--pie"], ["-r", "--pie"]] {
        let mut args = vec!["-o", "out.wasm", "in.o", "--no-gc-sections"];
        args.extend_from_slice(&flags);
        assert!(parse(&args, false).is_err(), "{flags:?}");
    }
}

#[test]
fn threading_and_unresolved_policy_are_one_mode_each() {
    let opts = options(&["-o", "out.wasm", "in.o", "--cooperative-threading"]);
    assert_eq!(opts.threading, Threading::Cooperative);
    assert_eq!(options(&["-o", "out.wasm", "in.o", "--shared-memory"]).threading, Threading::SharedMemory);
    assert!(parse(&["-o", "out.wasm", "in.o", "--shared-memory", "--cooperative-threading"], false).is_err());
    let policy = |flags: &[&str]| {
        let mut args = vec!["-o", "out.wasm", "in.o"];
        args.extend_from_slice(flags);
        options(&args).unresolved
    };
    assert_eq!(policy(&[]), Unresolved::ReportAll);
    assert_eq!(policy(&["--unresolved-symbols=import-dynamic"]), Unresolved::ImportDynamic);
    // --allow-undefined wins whatever follows it, as in wasm-ld.
    assert_eq!(policy(&["--allow-undefined", "--unresolved-symbols=import-dynamic"]), Unresolved::IgnoreAll);
}

#[test]
fn empty_arguments_are_skipped_as_wasm_ld_skips_them() {
    let opts = options(&["", "-o", "out.wasm", "", "in.o", ""]);
    let inputs: Vec<_> = opts.inputs.iter().map(|(path, _)| path.to_str().unwrap()).collect();
    assert_eq!(inputs, ["in.o"]);
}
