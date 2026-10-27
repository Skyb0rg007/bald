use bald_macho_dylib::parse_tbd_text;
#[test]
fn excluded_documents_rollback_every_contribution_in_both_routes() {
    let root = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /root\nreexported-libraries:\n - libraries: [ /inline ]\nexports:\n - targets: [ arm64-macos ]\n   symbols: [ _root ]\n";
    for legacy in [false, true] {
        for live in [false, true] {
            for late in [false, true] {
                let tag = if legacy {
                    "--- !tapi-tbd-v3\narchs: [ arm64 ]\n"
                } else {
                    "--- !tapi-tbd\ntbd-version: 4\n"
                };
                let select = if legacy {
                    format!("platform: {}\n", if live { "macosx" } else { "ios" })
                } else {
                    format!(
                        "targets: [ {} ]\n",
                        if live { "arm64-macos" } else { "x86_64-macos" }
                    )
                };
                let records = "install-name: /inline\nexports:\n - archs: [ arm64 ]\n   symbols: [ _strong ]\n   weak-def-symbols: [ _weak ]\n   thread-local-symbols: [ _tls ]\n   re-exports: [ /dependency ]\n";
                let records = if legacy {
                    records.to_owned()
                } else {
                    records.replace(" - archs: [ arm64 ]", " - targets: [ arm64-macos ]").replace("weak-def-symbols:", "weak-symbols:").replace("   re-exports: [ /dependency ]", "reexported-libraries:\n - targets: [ arm64-macos ]\n   libraries: [ /dependency ]")
                };
                let inline = if late {
                    format!("{tag}{records}{select}")
                } else {
                    format!("{tag}{select}{records}")
                };
                // Exercise rollback at the end and at the next document boundary.
                for tail in [
                    "...\n",
                    "--- !tapi-tbd\ntargets: [ arm64-macos ]\ninstall-name: /next\n...\n",
                ] {
                    let text = format!("{root}{inline}{tail}");
                    for metadata in [false, true] {
                        let d = if metadata {
                            parse_tbd_text::<false>(&text, Some("arm64-macos"), &|_| false)
                        } else {
                            parse_tbd_text::<true>(&text, Some("arm64-macos"), &|_| true)
                        }
                        .unwrap();
                        assert_eq!(d.weak_exports.len(), usize::from(live), "{text}");
                        assert_eq!(
                            d.reexported,
                            if live {
                                vec!["/dependency"]
                            } else {
                                vec!["/inline"]
                            },
                            "{text}"
                        );
                        assert_eq!(
                            d.thread_local_exports.len(),
                            usize::from(live && !metadata),
                            "{text}"
                        );
                        assert_eq!(
                            d.exports.len(),
                            if metadata {
                                0
                            } else if live {
                                4
                            } else {
                                1
                            },
                            "{text}"
                        );
                        assert_eq!(
                            d.inlined.iter().any(|i| i.install_name == "/inline"),
                            live,
                            "{text}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_ends_preserve_root_and_implicit_following_document_metadata() {
    for arch in ["arm64", "x86_64"] {
        for metadata in [false, true] {
            for excluded in [false, true] {
                for explicit in [false, true] {
                    let root = format!(
                        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /root\ncurrent-version: 3.2.1\ncompatibility-version: 2.1\nexports:\n - targets: [ {arch}-macos ]\n   symbols: [ _root ]\n...\n"
                    );
                    let foreign = if arch == "arm64" { "x86_64" } else { "arm64" };
                    let selected = if excluded { foreign } else { arch };
                    let child = format!(
                        "{}archs: [ {selected} ]\nplatform: macosx\ninstall-name: /child\ncurrent-version: 9.8.7\ncompatibility-version: 7.6.5\nexports:\n - archs: [ {selected} ]\n   symbols: [ _child ]\n   weak-def-symbols: [ _weak ]\n...\n",
                        if explicit { "---\n" } else { "" }
                    );
                    let tail = format!(
                        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /tail\nexports:\n - targets: [ {arch}-macos ]\n   symbols: [ _tail ]\n...\n"
                    );
                    let text = root + &child + &tail;
                    let target = format!("{arch}-macos");
                    let parsed = if metadata {
                        parse_tbd_text::<false>(&text, Some(&target), &|_| false)
                    } else {
                        parse_tbd_text::<true>(&text, Some(&target), &|_| true)
                    }
                    .unwrap();
                    assert_eq!(parsed.install_name, "/root");
                    assert_eq!(parsed.current_version, 0x3_0201);
                    assert_eq!(parsed.compatibility_version, 0x2_0100);
                    assert_eq!(parsed.inlined.len(), if excluded { 1 } else { 2 });
                    if !excluded {
                        assert_eq!(parsed.inlined[0].install_name, "/child");
                        assert_eq!(parsed.inlined[0].current_version, 0x9_0807);
                        assert_eq!(parsed.inlined[0].compatibility_version, 0x7_0605);
                        assert_eq!(
                            parsed.inlined[0].exports,
                            if metadata { 0..0 } else { 1..3 }
                        );
                        assert_eq!(parsed.inlined[0].weak_exports, 0..1);
                    }
                    assert_eq!(parsed.inlined.last().unwrap().install_name, "/tail");
                    assert_eq!(
                        parsed.inlined.last().unwrap().exports,
                        if metadata {
                            0..0
                        } else if excluded {
                            1..2
                        } else {
                            3..4
                        }
                    );
                    assert_eq!(
                        parsed.exports.len(),
                        if metadata {
                            0
                        } else if excluded {
                            2
                        } else {
                            4
                        }
                    );
                    assert_eq!(parsed.weak_exports.len(), usize::from(!excluded));
                }
            }
        }
    }
}
