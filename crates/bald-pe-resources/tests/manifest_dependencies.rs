use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::{build, default_manifest};

fn directive_object(text: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 60];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(text.len() as u32).to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x00100a00u32.to_le_bytes());
    bytes.extend_from_slice(text);
    bytes
}

#[test]
fn first_appearance_order_survives_large_cross_source_duplicate_sets() {
    for count in [0, 1, 8, 31, 32, 33, 64, 256] {
        let names: Vec<_> = (0..count).rev().map(|i| format!("name='component{i}'")).collect();
        let mut opts = PeArgs { manifest_embed: true, timestamp: 77, ..Default::default() };
        // Options precede object directives; equal text can have different storage.
        opts.manifest_dependencies.extend(names.iter().step_by(2).cloned());
        opts.manifest_dependencies.extend(names.iter().step_by(2).cloned());
        let text: String = names.iter().map(|n| format!(r#" /manifestdependency:"{n}""#)).collect();
        let bytes = directive_object(text.as_bytes());
        let mut objects = [CoffObject::parse("directives.obj", &bytes).unwrap()];
        let mut expected = default_manifest(&[], &PeArgs::default()).unwrap();
        expected.truncate(expected.len() - "</assembly>".len());
        for name in names.iter().step_by(2).chain(names.iter().skip(1).step_by(2)) {
            expected.push_str("<dependency><dependentAssembly><assemblyIdentity ");
            expected.push_str(name);
            expected.push_str("/></dependentAssembly></dependency>");
        }
        expected.push_str("</assembly>");
        assert_eq!(default_manifest(&objects, &opts).unwrap(), expected);
        let mut warnings = Vec::new();
        let embedded = build(&[], &mut objects, &opts, 0x8664, (false, false), CacheRecorder::default(), &mut warnings)
            .unwrap()
            .unwrap();
        assert!(warnings.is_empty());
        assert!(embedded.windows(expected.len()).any(|bytes| bytes == expected.as_bytes()));
    }
}

#[test]
fn invalid_utf8_directive_still_errors_after_many_unique_dependencies() {
    let bytes = directive_object(b" /manifestdependency:\"bad\xff\"");
    let objects = [CoffObject::parse("bad.obj", &bytes).unwrap()];
    for count in [0, 32, 33, 256] {
        let opts =
            PeArgs { manifest_dependencies: (0..count).map(|i| format!("name='{i}'")).collect(), ..Default::default() };
        assert_eq!(default_manifest(&objects, &opts).unwrap_err().to_string(), "manifest dependency is not UTF-8");
    }
}

#[test]
fn uac_fragments_match_formatted_xml_for_enabled_disabled_and_utf8_settings() {
    for enabled in [false, true] {
        for level in ["\"asInvoker\"", "\"highestAvailable\"", "\"requireAdministrator\"", "λ_日本語"] {
            for access in ["\"false\"", "\"true\"", "arbitrary setting"] {
                let mut opts = PeArgs {
                    manifest_uac: false,
                    manifest_level: level.into(),
                    manifest_ui_access: access.into(),
                    ..Default::default()
                };
                let mut expected = default_manifest(&[], &opts).unwrap();
                expected.truncate(expected.len() - "</assembly>".len());
                if enabled {
                    expected.push_str(&format!(
                        r#"<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level={} uiAccess={}/></requestedPrivileges></security></trustInfo>"#,
                        level, access));
                }
                expected.push_str("</assembly>");
                opts.manifest_uac = enabled;
                assert_eq!(default_manifest(&[], &opts).unwrap(), expected);
            }
        }
    }
}

#[test]
fn lld_manifest_dependency_uses_reference_indentation_and_spacing() {
    let opts = PeArgs {
        lld_link: true,
        manifest_uac: false,
        manifest_dependencies: vec!["type='win32' name='x'".to_owned()],
        ..PeArgs::default()
    };
    assert_eq!(
        default_manifest(&[], &opts).unwrap(),
        concat!(
            "<?xml version=\"1.0\" standalone=\"yes\"?>\n",
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"\n",
            "          manifestVersion=\"1.0\">\n",
            "  <dependency>\n    <dependentAssembly>\n",
            "      <assemblyIdentity type='win32' name='x' />\n",
            "    </dependentAssembly>\n  </dependency>\n</assembly>\n",
        )
    );
}
