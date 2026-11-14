use bald_lto_abi::{LDPK_DEF, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, PluginSym};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};
#[test]
fn explicit_shared_references_preserve_only_exportable_ir() {
    let mut count = 0;
    for shared_at in [0, 2] {
        for lld in [false, true] {
            for visibility in [0, 1, 2, 3] {
                for excluded in [false, true] {
                    for local in [false, true] {
                        for root in [0, 1, 2] {
                            let claimed = [ClaimedFile {
                                handle: 0,
                                probed: false,
                                plugin: 0,
                                name: "m.o",
                                position: bald_lto_comdat::Place::at(1),
                                symbols: vec![PluginSym {
                                    name: b"cb".to_vec(),
                                    kind: LDPK_DEF,
                                    visibility,
                                    size: 0,
                                    has_comdat: false,
                                }],
                                excluded,
                            }];
                            let mut native = NativeSymbols::default();
                            if root == 1 {
                                native.shared_references.insert(b"cb", shared_at);
                            } else if root == 2 {
                                native.references.insert(b"cb");
                            }
                            let script = local.then(|| {
                                bald_version_script::VersionScript::parse("{global:main;local:cb;};").unwrap()
                            });
                            let options = ResolutionOptions {
                                exports_all: false,
                                preserve_all: false,
                                allow_multiple_definitions: false,
                                duplicate_warnings: None,
                                lld,
                                comdats: None,
                                demangle: false,
                                version_script: script.as_ref(),
                                dynamic_list: None,
                            };
                            let answer = build_resolutions(&claimed, &native, options).unwrap();
                            let expected = if root == 2
                                || (root == 1
                                    && shared_at > 1
                                    && !lld
                                    && !excluded
                                    && !local
                                    && matches!(visibility, 0 | 3))
                            {
                                LDPR_PREVAILING_DEF
                            } else {
                                LDPR_PREVAILING_DEF_IRONLY
                            };
                            assert_eq!(
                                answer.values[0].1,
                                [expected],
                                "shared_at={shared_at} lld={lld} visibility={visibility} excluded={excluded} local={local} root={root}"
                            );
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    println!("{count} preservation/exportability/native/LLD controls passed");
}
