use bald_error::{already_reported, fatal_warnings, message};
use bald_error_core::ErrorKind;

#[test]
fn fatal_warnings_has_a_message_but_the_cli_prints_nothing() {
    let error = fatal_warnings();
    assert_eq!(error.kind(), ErrorKind::FatalWarnings);
    assert_eq!(error.to_string(), "warnings were treated as errors");
    assert!(already_reported(&error));
    // Wasm prints its own summary, which the CLI must still show.
    assert!(!already_reported(&message(ErrorKind::FatalWarnings, "link failed because --fatal-warnings is enabled")));
    assert!(!already_reported(&message(ErrorKind::InvalidInput, "warnings were treated as errors")));
}
