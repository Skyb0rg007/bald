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
