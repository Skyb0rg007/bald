use bald_macho_dylib::parse_tbd_text;
#[test]
fn excluded_documents_rollback_every_contribution_in_both_routes() {
    let root = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /root\nexports:\n - targets: [ arm64-macos ]\n   symbols: [ _root ]\n";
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
                        assert_eq!(d.reexported.len(), usize::from(live), "{text}");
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
