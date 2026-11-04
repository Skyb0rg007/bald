use bald_args::parse;
use std::ops::ControlFlow;

#[test]
fn native_ctf_policy_flags_accept_both_value_spellings() {
    for flags in [
        vec!["--ctf-variables"],
        vec!["--ctf-share-types=share-unconflicted"],
        vec!["--ctf-share-types", "share-unconflicted"],
    ] {
        let args = parse(flags.into_iter().chain(["a.o"])).unwrap();
        let ControlFlow::Continue(args) = args else { panic!("unexpected print request") };
        assert_eq!(args.common.inputs.len(), 1);
    }
}

#[test]
fn unsupported_ctf_sharing_is_not_silently_accepted() {
    for flags in [vec!["--ctf-share-types=share-duplicated"], vec!["--ctf-share-types", "bad"]] {
        let error = parse(flags.into_iter().chain(["a.o"])).err().unwrap().to_string();
        assert!(error.contains("supported method is share-unconflicted"), "{error}");
    }
    assert!(parse(["--ctf-share-types"].into_iter()).is_err());
}
