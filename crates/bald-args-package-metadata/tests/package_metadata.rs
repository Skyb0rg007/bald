use bald_args_package_metadata::check_package_metadata;

#[test]
fn rejects_trailing_commas() {
    for text in ["[1,]", "{\"key\":true,}", "{\"nested\":[null,]}"] {
        assert!(check_package_metadata(text).is_err(), "accepted {text:?}");
    }
}

#[test]
fn rejects_malformed_numbers() {
    for text in ["01", "-01", "1.", "1e", "1e+", "1e-", "1+2", "1-2", "1..2", "-.1", "[00]", "{\"key\":1e}"] {
        assert!(check_package_metadata(text).is_err(), "accepted {text:?}");
    }
}

#[test]
fn rejects_invalid_strings_and_whitespace() {
    for text in [
        r#""\q""#,
        r#""\x20""#,
        r#""\u""#,
        r#""\u123""#,
        r#""\u12xz""#,
        "\"raw\nnewline\"",
        "\"raw\0nul\"",
        "\"raw\t tab\"",
        "\u{c}null",
        "null\u{c}",
        "[\u{c}null]",
        "{\"key\"\u{c}:true}",
    ] {
        assert!(check_package_metadata(text).is_err(), "accepted {text:?}");
    }
}

#[test]
fn accepts_json_values_without_rewriting_them() {
    for text in [
        "null",
        "true",
        "false",
        "0",
        "-0",
        "12",
        "-12",
        "0.25",
        "1e2",
        "1E+2",
        "-1.25e-2",
        "[]",
        "{}",
        "[1,2,3]",
        "\r\n\t null ",
        r#""\"\\\/\b\f\n\r\t\u0001\uABcd""#,
        r#"{"name":"café 🦀","nested":[true,false,null,{},[]]}"#,
    ] {
        assert!(check_package_metadata(text).is_ok(), "rejected {text:?}");
    }
}

#[test]
fn rejects_incomplete_values_and_excessive_nesting() {
    for text in ["", "[", "{", "\"", "\"\\", "-", "[1", "{\"key\":", "null true"] {
        assert!(check_package_metadata(text).is_err(), "accepted {text:?}");
    }
    let text = format!("{}0{}", "[".repeat(257), "]".repeat(257));
    assert!(check_package_metadata(&text).is_err());
}

#[test]
fn accepts_bounded_reference_nesting() {
    for depth in [64, 65, 100, 256] {
        let array = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        let object = format!("{}0{}", "{\"x\":".repeat(depth), "}".repeat(depth));
        assert!(check_package_metadata(&array).is_ok());
        assert!(check_package_metadata(&object).is_ok());
    }
    // Many more open containers fail at the bound, without overflowing the stack.
    assert!(check_package_metadata(&"[".repeat(100_000)).is_err());
}

#[test]
fn gnu_rejects_invalid_unicode_and_numeric_range() {
    for text in [
        r#"{"x":"\u0000"}"#,
        r#"{"\u0000":0}"#,
        r#"{"x":"\ud800"}"#,
        r#"{"x":"\udc00"}"#,
        r#"{"x":"\ud800\u0041"}"#,
        "[9223372036854775808]",
        "[-9223372036854775809]",
        "[1e9999]",
    ] {
        assert!(check_package_metadata(text).is_err(), "accepted {text}");
    }
    for text in [
        r#"{"x":"\ud83d\ude00"}"#,
        "[9223372036854775807]",
        "[-9223372036854775808]",
        "[1e-9999]",
        "[1.7976931348623157e308]",
    ] {
        assert!(check_package_metadata(text).is_ok(), "rejected {text}");
    }
}

/// Severity: wrong-output (an extra, empty `.note.package`).
/// Reference: LLD 23 creates its package-metadata note only when the last
/// `--package-metadata=` value is non-empty (`if
/// (!ctx.arg.packageMetadata.empty())`); `ld.lld --package-metadata=`
/// writes no note.
/// Repro: `ld.lld t.o --package-metadata= -o t` → LLD: no `.note.package`;
/// bald wrote a 20-byte note with an empty descriptor.
/// Offender: `parse_package_metadata` (ld.lld branch returned `Some("")`).
/// Fixed.
#[test]
fn a34_lldopts_01_lld_empty_value_requests_no_note() {
    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    assert_eq!(bald_args_package_metadata::parse_package_metadata("", true, &diagnostics).unwrap(), None);
    assert_eq!(
        bald_args_package_metadata::parse_package_metadata("{}", true, &diagnostics).unwrap().as_deref(),
        Some("{}")
    );
}
