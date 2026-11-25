use bald_pe_implib::{definition_file, lld_link_definition_file};
use bald_pe_write_types::{ExportRenames, ExportSymbol};

fn symbol(name: &str, ordinal: u16) -> ExportSymbol {
    ExportSymbol {
        name: name.to_owned().into(),
        symbol: None,
        ordinal,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

#[test]
fn library_header_forwarders_and_flags_follow_each_mode() {
    let flagged = ExportSymbol { is_data: true, noname: true, private: true, is_constant: true, ..symbol("all", 7) };
    let forwarded = ExportSymbol { forwarder: Some("lib.target".into()), ..symbol("fwd", 2) };
    let exports = [flagged, forwarded];
    assert_eq!(
        text(definition_file(Some(b"example.dll"), &exports, None)),
        "LIBRARY example.dll\nEXPORTS\n  all @7 NONAME DATA PRIVATE\n  fwd=lib.target @2\n"
    );
    assert_eq!(
        text(definition_file(None, &exports, Some(false))),
        "EXPORTS\n    all @7 PRIVATE CONSTANT NONAME DATA\n    fwd = lib.target @2\n"
    );
    assert_eq!(text(definition_file(Some("λ space.dll".as_bytes()), &[], None)), "LIBRARY λ space.dll\nEXPORTS\n");
}

#[test]
fn internal_names_drop_only_i386s_leading_underscore() {
    let exports = [ExportSymbol { symbol: Some("_local@8".into()), ..symbol("visible", 1) }];
    assert_eq!(text(definition_file(None, &exports, Some(true))), "EXPORTS\n    visible = local@8 @1\n");
    assert_eq!(text(definition_file(None, &exports, Some(false))), "EXPORTS\n    visible = _local@8 @1\n");
    assert_eq!(text(definition_file(None, &exports, None)), "EXPORTS\n  visible @1\n");
}

#[test]
fn lld_link_definitions_list_table_names_ordinals_and_data() {
    let renamed = ExportSymbol {
        renames: Some(Box::new(ExportRenames { export_as: Some("shown".into()), ..Default::default() })),
        ..symbol("hidden", 3)
    };
    let exports = [renamed, ExportSymbol { is_data: true, noname: true, private: true, ..symbol("value", 65535) }];
    assert_eq!(text(lld_link_definition_file(&exports)), "EXPORTS\n    shown @3\n    value @65535 DATA\n");
    assert_eq!(text(lld_link_definition_file(&[])), "EXPORTS\n");
}
