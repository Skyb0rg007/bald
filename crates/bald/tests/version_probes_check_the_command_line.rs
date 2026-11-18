//! `ld -m X --version` is how build systems probe for an emulation. GNU ld
//! reads `-m` (and LDEMULATION) before anything else, so an unknown one
//! fails even with --version, and it accepts a leading "gld"; ld.lld parses
//! and checks the whole command line before printing --version or --help.
//! bald printed and exited 0 in both modes.
use std::process::Command;

fn status(personality: &str, args: &[&str], emulation: Option<&str>) -> bool {
    let mut command = Command::new(bald_test_support_base::bald_executable());
    command.arg(personality).args(args).env_remove("LDEMULATION");
    if let Some(name) = emulation {
        command.env("LDEMULATION", name);
    }
    command.output().unwrap().status.success()
}

#[test]
fn version_and_help_respect_invalid_options() {
    let gnu = "--personality=gnu";
    for args in [&["-m", "bogus", "--version"][..], &["--version", "-m", "bogus"], &["-m", "bogus", "-V"]] {
        assert!(!status(gnu, args, None), "{args:?}");
    }
    assert!(!status(gnu, &["--version"], Some("bogus")));
    assert!(status(gnu, &["-m", "gldelf_x86_64", "--version"], None));
    assert!(status(gnu, &["--version"], None));
    let lld = "--personality=lld";
    for args in
        [&["--version", "--bogus"][..], &["--version", "-m", "bogus"], &["-m", "bogus", "-v"], &["--help", "--bogus"]]
    {
        assert!(!status(lld, args, None), "{args:?}");
    }
    assert!(status(lld, &["--version"], None));
    assert!(status(lld, &["--help"], None));
}
