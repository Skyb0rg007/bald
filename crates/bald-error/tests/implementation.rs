use anyhow::{Context, Error};
use bald_error::implementation;

fn same_display_and_chain(actual: &Error, expected: &Error) {
    assert_eq!(actual.to_string(), expected.to_string());
    assert_eq!(format!("{actual:#}"), format!("{expected:#}"));
    assert_eq!(
        actual.chain().map(ToString::to_string).collect::<Vec<_>>(),
        expected
            .chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
}

#[test]
fn shared_messages_preserve_readable_errors_and_payload_downcasts() {
    let literal = implementation::literal("invalid signing schema");
    let expected = anyhow::anyhow!("invalid signing schema");
    same_display_and_chain(&literal, &expected);
    assert_eq!(
        literal.downcast_ref::<&str>(),
        Some(&"invalid signing schema")
    );

    let text = "import missing: provider.so".to_owned();
    let owned = implementation::message(text.clone());
    same_display_and_chain(&owned, &Error::msg(text.clone()));
    assert_eq!(owned.downcast_ref::<String>(), Some(&text));

    let missing = implementation::missing("authenticated import missing");
    same_display_and_chain(
        &missing,
        &None::<()>
            .context("authenticated import missing")
            .unwrap_err(),
    );
    assert_eq!(
        missing.downcast_ref::<&str>(),
        Some(&"authenticated import missing")
    );
    assert_eq!(missing.chain().count(), 1);
}

#[test]
fn attaching_context_keeps_the_original_root_error_and_boundary_category() {
    for (error, expected) in [
        (
            implementation::literal("unsigned addend"),
            "unsigned addend",
        ),
        (implementation::missing("missing slot"), "missing slot"),
    ] {
        let error = error.context("while writing image".to_owned());
        assert_eq!(error.chain().count(), 2);
        assert_eq!(error.downcast_ref::<&str>(), Some(&expected));
    }
    let error = implementation::literal("unknown schema").context("while reading PAuth metadata");
    assert_eq!(
        bald_error::categorize(bald_error::ErrorKind::Environment, error).kind(),
        bald_error::ErrorKind::Environment
    );
}

#[test]
fn shared_integer_contexts_preserve_typed_sources_and_context_chains() {
    let source = u32::try_from(u64::MAX).unwrap_err();
    let expected = Err::<(), _>(source)
        .context("offset exceeds u32")
        .unwrap_err();
    let actual = implementation::integer_context(source, "offset exceeds u32");
    same_display_and_chain(&actual, &expected);
    assert!(actual.downcast_ref::<std::num::TryFromIntError>().is_some());
    assert_eq!(actual.downcast_ref::<&str>(), Some(&"offset exceeds u32"));
    let message = "symbol offset exceeds u32".to_owned();
    let expected = Err::<(), _>(source).context(message.clone()).unwrap_err();
    let actual = implementation::integer_context_message(source, message.clone());
    same_display_and_chain(&actual, &expected);
    assert!(actual.downcast_ref::<std::num::TryFromIntError>().is_some());
    assert_eq!(actual.downcast_ref::<String>(), Some(&message));
    assert_eq!(actual.chain().count(), 2);
}

#[test]
fn shared_owned_option_context_preserves_display_payload_and_root() {
    let message = "output extent 17 exceeds image".to_owned();
    let expected = None::<()>.context(message.clone()).unwrap_err();
    let actual = implementation::missing_message(message.clone());
    same_display_and_chain(&actual, &expected);
    assert_eq!(actual.downcast_ref::<String>(), Some(&message));
    assert_eq!(actual.chain().count(), 1);
}

#[test]
fn shared_io_context_preserves_os_error_and_formatted_chain() {
    let message = "cannot read linker script script.ld".to_owned();
    let expected = Err::<(), _>(std::io::Error::from_raw_os_error(2))
        .context(message.clone())
        .unwrap_err();
    let actual =
        implementation::io_context_message(std::io::Error::from_raw_os_error(2), message.clone());
    same_display_and_chain(&actual, &expected);
    assert_eq!(
        actual
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(2)
    );
    assert_eq!(actual.downcast_ref::<String>(), Some(&message));
}

#[test]
fn shared_boundary_context_preserves_category_and_typed_source() {
    let message = "failed to parse linker script script.ld".to_owned();
    let make_source =
        || bald_error::message(bald_error::ErrorKind::InvalidInvocation, "unexpected token");
    let expected = Err::<(), _>(make_source())
        .context(message.clone())
        .unwrap_err();
    let actual = implementation::boundary_context_message(make_source(), message.clone());
    same_display_and_chain(&actual, &expected);
    assert_eq!(
        actual.downcast_ref::<bald_error::Error>().unwrap().kind(),
        bald_error::ErrorKind::InvalidInvocation
    );
    assert_eq!(actual.downcast_ref::<String>(), Some(&message));
    assert_eq!(
        bald_error::categorize(bald_error::ErrorKind::Environment, actual).kind(),
        bald_error::ErrorKind::InvalidInvocation
    );
}

#[test]
fn shared_bare_integer_errors_preserve_the_typed_payload_without_context() {
    let source = u32::try_from(u64::MAX).unwrap_err();
    let expected = Error::new(source);
    let actual = implementation::integer(source);
    same_display_and_chain(&actual, &expected);
    assert!(actual.downcast_ref::<std::num::TryFromIntError>().is_some());
    assert!(actual.downcast_ref::<&str>().is_none());
    assert_eq!(actual.chain().count(), 1);
    assert!(actual.source().is_none());
}

#[test]
fn shared_dynamic_context_preserves_all_nested_typed_sources() {
    let make_source = || Error::new(std::io::Error::from_raw_os_error(2)).context("inner context");
    let message = "reading generated object /tmp/generated.o".to_owned();
    let expected = Err::<(), _>(make_source())
        .with_context(|| message.clone())
        .unwrap_err();
    let actual = implementation::context_message(make_source(), message.clone());
    same_display_and_chain(&actual, &expected);
    assert_eq!(actual.chain().count(), 3);
    assert_eq!(actual.downcast_ref::<String>(), Some(&message));
    assert_eq!(actual.downcast_ref::<&str>(), Some(&"inner context"));
    assert_eq!(
        actual
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(2)
    );
}
