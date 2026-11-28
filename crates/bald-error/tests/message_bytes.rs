use bald_error::{Diagnostic, categorize, message_bytes};
use bald_error_core::ErrorKind;

#[test]
fn exact_bytes_survive_contexts_and_subsystem_boundaries() {
    let raw = message_bytes(ErrorKind::InvalidInput, "assertion: ", b"raw\xff\xc3");
    assert_eq!(bald_error::display_bytes(&raw).unwrap(), b"assertion: raw\xff\xc3");
    let diagnostic = Diagnostic::from(raw);
    let error = categorize(ErrorKind::InvalidInvocation, anyhow::Error::new(diagnostic).context("expression"));
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(bald_error::display_bytes(&error).unwrap(), b"expression: assertion: raw\xff\xc3");
    let error = categorize(ErrorKind::Environment, error.into_anyhow().context("layout"));
    assert_eq!(bald_error::display_bytes(&error).unwrap(), b"layout: expression: assertion: raw\xff\xc3");
    let nested = Diagnostic::from(message_bytes(ErrorKind::InvalidInput, "", b"raw\xff")).context("include");
    let error = categorize(ErrorKind::InvalidInput, anyhow::Error::new(nested));
    assert_eq!(bald_error::display_bytes(&error).unwrap(), b"include: raw\xff");
    assert!(bald_error::display_bytes(&bald_error::message(ErrorKind::InvalidInput, "ordinary")).is_none());
}
