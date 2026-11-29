use bald_args_state::PrintRequest;

#[test]
fn gnu_help_advertises_no_demangle_for_gcc_configure() {
    let help = bald_args_values::print_text(PrintRequest::DetailedHelp);
    let line = help.lines().find(|line| line.trim_start().starts_with("--no-demangle ")).unwrap();
    assert!(line.contains("Do not demangle symbol names"));
}
