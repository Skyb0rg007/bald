use anyhow::Context;

#[test]
fn cold_missing_placement_preserves_the_original_error() {
    for name in [b"symbol".as_slice(), b"", b"\xffname"] {
        let previous = None::<()>
            .with_context(|| {
                format!(
                    "resolved symbol {} has no input section",
                    String::from_utf8_lossy(name)
                )
            })
            .unwrap_err();
        let current = bald_layout_assign_symbols::prep::missing_section(name);
        assert_eq!(current.to_string(), previous.to_string());
        assert_eq!(format!("{current:?}"), format!("{previous:?}"));
        assert_eq!(
            current.downcast_ref::<String>(),
            previous.downcast_ref::<String>()
        );
        assert_eq!(
            current.chain().map(ToString::to_string).collect::<Vec<_>>(),
            previous
                .chain()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
        assert!(current.source().is_none());
    }
}
