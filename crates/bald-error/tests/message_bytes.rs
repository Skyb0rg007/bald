use bald_error::{Diagnostic, ErrorKind, categorize, message_bytes};

#[test]
fn exact_bytes_survive_contexts_and_subsystem_boundaries() {
    let raw = message_bytes(ErrorKind::MalformedInput, "assertion: ", b"raw\xff\xc3");
    assert_eq!(raw.display_bytes().unwrap(), b"assertion: raw\xff\xc3");
    let diagnostic = Diagnostic::from(raw);
    let error = categorize(
        ErrorKind::InvalidInvocation,
        anyhow::Error::new(diagnostic).context("expression"),
    );
    assert_eq!(error.kind(), ErrorKind::MalformedInput);
    assert_eq!(
        error.display_bytes().unwrap(),
        b"expression: assertion: raw\xff\xc3"
    );
    let error = categorize(
        ErrorKind::Environment,
        error.into_anyhow().context("layout"),
    );
    assert_eq!(
        error.display_bytes().unwrap(),
        b"layout: expression: assertion: raw\xff\xc3"
    );
    let nested = Diagnostic::from(message_bytes(ErrorKind::MalformedInput, "", b"raw\xff"))
        .context("include");
    let error = categorize(ErrorKind::MalformedInput, anyhow::Error::new(nested));
    assert_eq!(error.display_bytes().unwrap(), b"include: raw\xff");
    assert!(
        bald_error::message(ErrorKind::MalformedInput, "ordinary")
            .display_bytes()
            .is_none()
    );
}
