mod support {
    pub mod accepted;
}

use support::accepted::accepted;

#[test]
fn response_quoting_accepts_all_lld_forms_but_not_gnu() {
    for flags in [
        vec!["--rsp-quoting=windows"],
        vec!["--rsp-quoting=posix"],
        vec!["--rsp-quoting", "windows"],
        vec!["--rsp-quoting", "posix"],
    ] {
        assert!(accepted("ld.lld", &flags), "{flags:?}");
        assert!(!accepted("ld.bfd", &flags), "{flags:?}");
    }
    for flags in [
        vec!["-rsp-quoting=windows"],
        vec!["-rsp-quoting", "posix"],
        vec!["--rsp-quoting"],
        vec!["--rsp-quoting=nonsense"],
        vec!["--rsp-quoting-extra"],
    ] {
        assert!(!accepted("ld.lld", &flags), "{flags:?}");
    }
}

#[test]
fn direct_remap_rules_follow_the_selected_dialect() {
    for flags in [vec!["--remap-inputs=a.o=b=c.o"], vec!["--remap-inputs", "a.o=b=c.o"]] {
        assert!(accepted("ld.bfd", &flags));
        assert!(!accepted("ld.lld", &flags));
    }
}
