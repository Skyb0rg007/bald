use bald_macho_dylib::parse_tbd_text;

fn parse(text: &str) -> bald_error::Result<bald_macho_dylib::MachoDylib> {
    parse_tbd_text::<true>(text, Some("arm64"), &|_| true)
}

#[test]
fn document_targets_apply_to_exports_and_reexported_libraries() {
    assert!(parse("--- !tapi-tbd\ntargets: [ x86_64-macos ]\ninstall-name: /wrong\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _wrong ]\nreexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ /wrong-dependency ]\n").is_err());
}

#[test]
fn target_filters_do_not_leak_into_other_sections_or_documents() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _wrong ]\nreexports:\n  - symbols: [ _right ]\n--- !tapi-tbd\ninstall-name: /embedded\nexports:\n  - symbols: [ _embedded ]\n").unwrap();
    assert_eq!(library.exports, [b"_right".to_vec(), b"_embedded".to_vec()]);
}

#[test]
fn versions_are_read_without_a_document_marker() {
    let library =
        parse("install-name: /root\ncurrent-version: 2.3.4\ncompatibility-version: 1.2\n").unwrap();
    assert_eq!(library.current_version, 0x20304);
    assert_eq!(library.compatibility_version, 0x10200);
}

#[test]
fn invalid_versions_are_rejected() {
    for version in ["1.2.3.4", "65536", "1.256", "1.2.256", "garbage", "1..2"] {
        for key in ["current-version", "compatibility-version"] {
            let text = format!("--- !tapi-tbd\ninstall-name: /root\n{key}: {version}\n");
            assert!(parse(&text).is_err(), "accepted {key}: {version}");
        }
    }
}

#[test]
fn each_document_resets_the_objc_name_format() {
    let library = parse("--- !tapi-tbd-v2\ninstall-name: /root\n--- !tapi-tbd\ntbd-version: 4\ninstall-name: /embedded\nexports:\n  - symbols: [ _foo ]\n    objc-classes: [ _Swift ]\n").unwrap();
    assert!(library.exports.contains(&b"_OBJC_CLASS_$__Swift".to_vec()));
}

#[test]
fn commas_and_brackets_inside_quoted_names_are_literal() {
    let library = parse("--- !tapi-tbd\ninstall-name: '/root[lib'\nexports:\n  - symbols: [ '_comma,name', '_bracket[name', '_end]name' ]\n    weak-symbols: [ '_weak' ]\n").unwrap();
    assert_eq!(library.install_name, "/root[lib");
    assert_eq!(
        library.exports,
        [
            b"_comma,name".to_vec(),
            b"_bracket[name".to_vec(),
            b"_end]name".to_vec(),
            b"_weak".to_vec()
        ]
    );
}

#[test]
fn multiline_unquoted_lists_keep_every_symbol() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [\n      _one,\n      _two, _three\n    ]\n").unwrap();
    assert_eq!(
        library.exports,
        [b"_one".to_vec(), b"_two".to_vec(), b"_three".to_vec()]
    );
}

#[test]
fn escaped_quotes_and_comment_brackets_keep_record_boundaries() {
    let library = parse("--- !tapi-tbd\n# [ ignored ' comment\ninstall-name: /root\nexports:\n  - symbols: [ '_one',\n      \"_comma,\\\"quoted\", '_doubled''quote', '_line\nbreak' ]\n").unwrap();
    assert_eq!(
        library.exports,
        [
            b"_one".to_vec(),
            b"_comma,\\\"quoted".to_vec(),
            b"_doubled''quote".to_vec(),
            b"_line\nbreak".to_vec()
        ]
    );
}

#[test]
fn hashes_inside_long_unquoted_names_stay_literal() {
    let name = format!("_name{}", "#".repeat(65536));
    let text = format!("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [ {name} ]\n");
    assert_eq!(parse(&text).unwrap().exports, [name.into_bytes()]);
}

#[test]
fn blank_lines_and_comments_preserve_export_and_reexport_blocks() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n\n  - symbols: [ _one ]\n# between export entries\n  - symbols: [ _two ]\nreexported-libraries:\n\n  - libraries: [ /one ]\n# between library entries\n  - libraries: [ /two ]\n").unwrap();
    assert_eq!(library.exports, [b"_one".to_vec(), b"_two".to_vec()]);
    assert_eq!(library.reexported, ["/one", "/two"]);
}

#[test]
fn trailing_comments_do_not_change_metadata_or_section_keys() {
    let library = parse("--- !tapi-tbd-v2 # format\ninstall-name: '/root' # name\ncurrent-version: 2.3 # version\ncompatibility-version: 1 # version\nexports: # exports\n  - archs: [ arm64 ] # targets\n    objc-classes: [ _Class ] # classes\n").unwrap();
    assert_eq!(library.install_name, "/root");
    assert_eq!(library.current_version, 0x20300);
    assert_eq!(library.compatibility_version, 0x10000);
    assert_eq!(
        library.exports,
        [
            b"_OBJC_CLASS_$_Class".to_vec(),
            b"_OBJC_METACLASS_$_Class".to_vec()
        ]
    );
}

#[test]
fn multiline_list_comments_do_not_become_export_names() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [ _one, # ignore ], ' and commas,\n      '_two#literal', # ignore [,\n      _three#literal ] # ignored\n").unwrap();
    assert_eq!(
        library.exports,
        [
            b"_one".to_vec(),
            b"_two#literal".to_vec(),
            b"_three#literal".to_vec()
        ]
    );
}

#[test]
fn comment_markers_in_quoted_metadata_are_literal() {
    let library = parse("--- !tapi-tbd\ninstall-name: '/root # literal' # ignored\nreexported-libraries:\n  - libraries: [ '/dependency # literal' ] # ignored\n").unwrap();
    assert_eq!(library.install_name, "/root # literal");
    assert_eq!(library.reexported, ["/dependency # literal"]);
}

/// Version 5 stubs are JSON, with the same content as the YAML forms.
#[test]
fn json_stubs_are_read() {
    let text = r#"{
  "tapi_tbd_version": 5,
  "main_library": {
    "target_info": [ { "target": "arm64-macos", "min_deployment": "10.13" }, { "target": "x86_64-macos" } ],
    "install_names": [ { "name": "/usr/lib/libv5.dylib" } ],
    "current_versions": [ { "version": "1.2.3" } ],
    "compatibility_versions": [ { "version": "1.1" } ],
    "reexported_libraries": [ { "names": [ "/usr/lib/libv5inner.dylib", "/usr/lib/libother.dylib" ] } ],
    "exported_symbols": [
      { "data": { "global": [ "_v5_data" ], "weak": [ "_v5_weak" ], "thread_local": [ "_v5_tls" ],
                  "objc_class": [ "V5Class" ], "objc_ivar": [ "V5Class._x" ], "objc_eh_type": [ "V5Class" ] },
        "text": { "global": [ "_v5_fn" ] } },
      { "targets": [ "x86_64-macos" ], "text": { "global": [ "_v5_x86" ] } }
    ],
    "reexported_symbols": [ { "text": { "global": [ "_v5_reex" ] } } ]
  },
  "libraries": [
    {
      "target_info": [ { "target": "arm64-macos" } ],
      "install_names": [ { "name": "/usr/lib/libv5inner.dylib" } ],
      "exported_symbols": [ { "text": { "global": [ "_v5_inner" ] } } ]
    }
  ]
}"#;
    assert!(bald_macho_dylib::is_tbd(text.as_bytes()));
    let library = parse(text).unwrap();
    assert_eq!(library.install_name, "/usr/lib/libv5.dylib");
    assert_eq!(library.current_version, 0x10203);
    assert_eq!(library.compatibility_version, 0x10100);
    assert_eq!(library.reexported, ["/usr/lib/libother.dylib"]);
    let exports: Vec<&str> = (library.exports.iter())
        .map(|name| std::str::from_utf8(name).unwrap())
        .collect();
    assert_eq!(
        exports,
        [
            "_v5_data",
            "_v5_tls",
            "_OBJC_CLASS_$_V5Class",
            "_OBJC_METACLASS_$_V5Class",
            "_OBJC_EHTYPE_$_V5Class",
            "_OBJC_IVAR_$_V5Class._x",
            "_v5_weak",
            "_v5_fn",
            "_v5_reex",
            "_v5_inner"
        ]
    );
    assert_eq!(library.weak_exports, [b"_v5_weak".to_vec()]);
    let metadata =
        bald_macho_dylib::parse_tbd_text::<false>(text, Some("arm64"), &|_| true).unwrap();
    assert!(metadata.exports.is_empty());
    assert_eq!(metadata.weak_exports, [b"_v5_weak".to_vec()]);
}

/// A stub's later documents are the libraries it inlines: each records
/// where its exports sit, its versions, whether the stub re-exports it and
/// whether it names allowable clients.
#[test]
fn inlined_documents_are_recorded() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nreexported-libraries:\n  - libraries: [ /pub, /other ]\nexports:\n  - symbols: [ _root ]\n--- !tapi-tbd\ninstall-name: /pub\ncurrent-version: 5\ncompatibility-version: 2\nexports:\n  - symbols: [ _pub ]\n    weak-symbols: [ _weak ]\n--- !tapi-tbd\ninstall-name: /private\nallowable-clients:\n  - clients: [ x ]\nexports:\n  - symbols: [ _private ]\n").unwrap();
    assert_eq!(library.reexported, ["/other"]);
    let [public, private] = &library.inlined[..] else {
        panic!("{:?}", library.inlined);
    };
    assert_eq!(public.install_name, "/pub");
    assert_eq!(
        &library.exports[public.exports.clone()],
        [b"_pub".to_vec(), b"_weak".to_vec()]
    );
    assert_eq!(
        &library.weak_exports[public.weak_exports.clone()],
        [b"_weak".to_vec()]
    );
    assert_eq!(
        (public.current_version, public.compatibility_version),
        (0x50000, 0x20000)
    );
    assert!(public.reexported && !public.allowable_clients);
    assert_eq!(
        &library.exports[private.exports.clone()],
        [b"_private".to_vec()]
    );
    assert!(!private.reexported && private.allowable_clients);
    assert_eq!(private.current_version, 0x10000);
}

/// Version 5 stubs record their inlined libraries the same way.
#[test]
fn json_inlined_libraries_are_recorded() {
    let text = r#"{ "tapi_tbd_version": 5,
  "main_library": { "target_info": [{"target": "arm64-macos"}], "install_names": [ { "name": "/root" } ],
    "reexported_libraries": [ { "names": [ "/pub" ] } ],
    "exported_symbols": [ { "text": { "global": [ "_root" ] } } ] },
  "libraries": [ { "target_info": [{"target": "arm64-macos"}], "install_names": [ { "name": "/pub" } ],
    "current_versions": [ { "version": "5" } ],
    "exported_symbols": [ { "text": { "global": [ "_pub" ], "weak": [ "_weak" ] } } ] } ] }"#;
    let library = parse(text).unwrap();
    assert!(library.reexported.is_empty());
    let [public] = &library.inlined[..] else {
        panic!("{:?}", library.inlined);
    };
    assert_eq!(
        &library.exports[public.exports.clone()],
        [b"_pub".to_vec(), b"_weak".to_vec()]
    );
    assert_eq!(
        &library.weak_exports[public.weak_exports.clone()],
        [b"_weak".to_vec()]
    );
    assert_eq!(public.current_version, 0x50000);
    assert!(public.reexported && !public.allowable_clients);
}

#[test]
fn metadata_retains_weak_identities_without_materializing_exports() {
    let text = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/x/libweak.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _ordinary ]\n    weak-symbols: [ _weak ]\n  - targets: [ x86_64-macos ]\n    weak-symbols: [ _other_arch ]\n...\n";
    let metadata = bald_macho_dylib::parse_tbd_text::<false>(text, Some("arm64"), &|_| {
        panic!("metadata must not filter exports")
    })
    .unwrap();
    assert!(metadata.exports.is_empty());
    assert_eq!(metadata.weak_exports, [b"_weak".to_vec()]);
}

#[test]
fn yaml_and_json_metadata_reject_the_wrong_main_architecture() {
    for text in [
        "--- !tapi-tbd\ntargets: [ x86_64-macos ]\ninstall-name: /wrong\n",
        r#"{"tapi_tbd_version":5,"main_library":{"target_info":[{"target":"x86_64-macos"}],"install_names":[{"name":"/wrong"}]}}"#,
    ] {
        assert!(parse_tbd_text::<true>(text, Some("arm64"), &|_| true).is_err());
        assert!(parse_tbd_text::<false>(text, Some("arm64"), &|_| false).is_err());
    }
}

#[test]
fn v3_reexports_inside_export_entries_are_recorded() {
    let library = parse("--- !tapi-tbd-v3\narchs: [ arm64 ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - archs: [ arm64 ]\n    re-exports: [ /usr/lib/system/libsystem_c.dylib, /usr/lib/system/libx.dylib ]\n    symbols: [ _own ]\n  - archs: [ x86_64 ]\n    re-exports: [ /wrong ]\n--- !tapi-tbd-v3\narchs: [ arm64 ]\ninstall-name: /usr/lib/system/libsystem_c.dylib\nexports:\n  - archs: [ arm64 ]\n    symbols: [ _printf ]\n...\n").unwrap();
    assert_eq!(library.reexported, ["/usr/lib/system/libx.dylib"]);
    assert_eq!(library.inlined.len(), 1);
    assert!(library.inlined[0].reexported);
}

#[test]
fn untagged_v1_stubs_are_recognised_and_strip_objc_underscores() {
    let text = "---\narchs:           [ arm64 ]\nplatform:        macosx\ninstall-name:    /usr/lib/libv1.dylib\nexports:\n  - archs: [ arm64 ]\n    symbols: [ _f ]\n    objc-classes: [ _Cls ]\n...\n";
    assert!(bald_macho_dylib::is_tbd(text.as_bytes()));
    let library = parse(text).unwrap();
    assert_eq!(library.install_name, "/usr/lib/libv1.dylib");
    assert!(library.exports.contains(&b"_OBJC_CLASS_$_Cls".to_vec()));
}

/// LLVM's JSON writer sorts keys, so the version comes last.
#[test]
fn json_stubs_with_the_version_last_are_recognised() {
    let padding = " ".repeat(300);
    let text = format!(
        "{{\n  \"main_library\": {{{padding}\n    \"target_info\": [ {{ \"target\": \"arm64-macos\" }} ],\n    \"install_names\": [ {{ \"name\": \"/usr/lib/libsorted.dylib\" }} ],\n    \"exported_symbols\": [ {{ \"text\": {{ \"global\": [ \"_f\" ] }} }} ]\n  }},\n  \"tapi_tbd_version\": 5\n}}\n"
    );
    assert!(bald_macho_dylib::is_tbd(text.as_bytes()));
    let library = parse(&text).unwrap();
    assert_eq!(library.install_name, "/usr/lib/libsorted.dylib");
    assert_eq!(library.exports, [b"_f".to_vec()]);
}
