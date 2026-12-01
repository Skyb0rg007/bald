use bald_args_diagnostics::requested_color;

#[test]
fn color_settings_take_the_last_value_before_the_separator() {
    assert!(!requested_color(&[]));
    assert!(requested_color(&["--color-diagnostics=always"]));
    assert!(requested_color(&["-color-diagnostics=always"]));
    assert!(!requested_color(&["--color-diagnostics", "--no-color-diagnostics"]));
    assert!(requested_color(&["--no-color-diagnostics", "--color-diagnostics"]));
    assert!(!requested_color(&["--color-diagnostics", "--color-diagnostics=never"]));
    assert!(requested_color(&["--color-diagnostics", "--", "--no-color-diagnostics"]));
    assert!(!requested_color(&["--", "--color-diagnostics=always"]));
}
