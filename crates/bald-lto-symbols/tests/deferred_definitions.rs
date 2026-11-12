use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_lto_abi::{
    LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY,
    LDPR_PREVAILING_DEF_IRONLY_EXP, PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};
use bald_lto_symbols::initial_bindings::{
    preserve_at, preserve_definitions, preserve_with_history, preserve_with_native_history,
};

fn image(versioned: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 472];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 5)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, kind, offset, size, link, width) in [
        (1, 3u32, 384u64, 7u64, 0u32, 0u64),
        (2, 11, 392, 48, 1, 24),
        (3, if versioned { 0x6fffffff } else { 0 }, 440, 4, 2, 2),
        (4, if versioned { 0x6ffffffd } else { 0 }, 444, 28, 1, 0),
    ] {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&width.to_le_bytes());
    }
    bytes[384..391].copy_from_slice(b"\0f\0VER\0");
    bytes[416..420].copy_from_slice(&1u32.to_le_bytes());
    bytes[420] = 0x12;
    bytes[422..424].copy_from_slice(&0xfff1u16.to_le_bytes());
    bytes[442..444].copy_from_slice(&2u16.to_le_bytes());
    for (at, value) in [(444, 1u16), (448, 2), (450, 1)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[456..460].copy_from_slice(&20u32.to_le_bytes());
    bytes[464..468].copy_from_slice(&3u32.to_le_bytes());
    bytes
}

/// Give f a real allocated executable section instead of SHN_ABS. GNU's
/// post-plugin alias binding distinguishes these even with identical versions.
fn section_image(version: &[u8; 3]) -> Vec<u8> {
    let mut bytes = image(true);
    bytes[387..390].copy_from_slice(version);
    bytes.splice(384..384, [0u8; 64]);
    bytes[60..62].copy_from_slice(&6u16.to_le_bytes());
    for index in 1..5 {
        let at = 64 + index * 64 + 24;
        let offset = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) + 64;
        bytes[at..at + 8].copy_from_slice(&offset.to_le_bytes());
    }
    // The sixth section contains an actual return instruction at address 0x1000.
    bytes[388..392].copy_from_slice(&1u32.to_le_bytes());
    for (at, value) in [(392, 6u64), (400, 0x1000), (408, 536), (416, 1), (432, 1)] {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes[486..488].copy_from_slice(&5u16.to_le_bytes());
    bytes[488..496].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes.push(0xc3);
    bytes
}

fn claim(kind: u8) -> ClaimedFile<'static> {
    ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Place::at(0),
        excluded: false,
        symbols: vec![PluginSym { name: b"f".to_vec(), kind, visibility: 0, size: 0, has_comdat: false }],
    }
}

#[test]
fn needed_default_version_provider_settles_only_the_pending_plain_alias() {
    let storage = LinkStorage::new();
    let versioned = image(true);
    let plain = image(false);
    for later_versioned in [false, true] {
        let pending = SharedObject::parse(&storage, "pending.so".into(), "pending.so", &versioned, true).unwrap();
        let later = SharedObject::parse(
            &storage,
            "needed.so".into(),
            "needed.so",
            if later_versioned { &versioned } else { &plain },
            false,
        )
        .unwrap();
        let mut inputs = [RawInput::Dso(Box::new(pending)), RawInput::Dso(Box::new(later))];
        preserve_at(&mut inputs, &[b"f"], Some((&[1, 2], None, &[claim(LDPK_UNDEF)])));
        let RawInput::Dso(pending) = &inputs[0] else { panic!("not a DSO") };
        assert!(!pending.defs.contains_key(b"f".as_slice()));
        assert!(pending.defs.contains_key(b"f@VER".as_slice()), "explicit version identity survives");
    }
}

#[test]
fn section_backed_pending_default_alias_requires_the_later_providers_exact_version() {
    let storage = LinkStorage::new();
    let first_image = section_image(b"VER");
    let same_image = section_image(b"VER");
    let different_image = section_image(b"NEW");
    let plain_image = image(false);
    // GNU ld 2.44, GCC14 and LLVMgold19: both strong and weak IR keep
    // the first section-backed provider only when the versions match.
    // Existing SHN_ABS tests deliberately retain their distinct policy.
    for late_retained in [false, true] {
        for kind in [LDPK_UNDEF, LDPK_WEAKUNDEF] {
            for (later_image, same_version) in [(&same_image, true), (&different_image, false), (&plain_image, false)] {
                let first =
                    SharedObject::parse(&storage, "first.so".into(), "first.so", &first_image, !late_retained).unwrap();
                assert!(!first.defs[b"f".as_slice()].is_absolute());
                let later = SharedObject::parse(&storage, "later.so".into(), "later.so", later_image, false).unwrap();
                let mut inputs = [RawInput::Dso(Box::new(first)), RawInput::Dso(Box::new(later))];
                let claims = [claim(kind)];
                let references = if kind == LDPK_UNDEF { vec![b"f".as_slice()] } else { Vec::new() };
                preserve_with_history(
                    &mut inputs,
                    &references,
                    Some((&[1, 2], None, &claims)),
                    if late_retained { &[1] } else { &[] },
                );
                let RawInput::Dso(first) = &inputs[0] else { panic!("not DSO") };
                assert_eq!(first.defs.contains_key(b"f".as_slice()), same_version);
                assert!(first.defs.contains_key(b"f@VER".as_slice()), "explicit identity is never pruned");
                assert_eq!(first.as_needed, !late_retained, "alias filtering preserves dependency retention");
            }
        }
    }
}

#[test]
fn pending_dso_preserves_ir_visibility_without_forcing_regular_definitions() {
    let storage = LinkStorage::new();
    let versioned = image(true);
    for deferred in [false, true] {
        for kind in [LDPK_DEF, LDPK_WEAKDEF, LDPK_UNDEF] {
            for visibility in [0, 1, 2, 3] {
                for regular_reference in [false, true] {
                    let library =
                        SharedObject::parse(&storage, "lib.so".into(), "lib.so", &versioned, deferred).unwrap();
                    let inputs = [RawInput::Dso(Box::new(library))];
                    let mut native = NativeSymbols::default();
                    if regular_reference {
                        native.references.insert(b"f".as_slice());
                    }
                    let mut file = claim(kind);
                    file.symbols[0].visibility = visibility;
                    let claims = [file];
                    preserve_definitions(&inputs, &[0], &claims, &mut native);
                    let dynamic = deferred && kind != LDPK_UNDEF && !matches!(visibility, 1 | 2) && !regular_reference;
                    assert_eq!(native.dynamic.contains(b"f".as_slice()), dynamic);
                    assert_eq!(native.references.contains(b"f".as_slice()), regular_reference);
                    if kind != LDPK_UNDEF {
                        // GNU2.44's saved plugin resolutions distinguish an omittable
                        // IR copy from a definition demanded by an actual native use.
                        let resolutions = build_resolutions(
                            &claims,
                            &native,
                            ResolutionOptions {
                                exports_all: false,
                                preserve_all: false,
                                allow_multiple_definitions: false,
                                duplicate_warnings: None,
                                lld: false,
                                comdats: None,
                                demangle: false,
                                version_script: None,
                                dynamic_list: None,
                            },
                        )
                        .unwrap();
                        assert_eq!(
                            resolutions.values[0].1,
                            [if regular_reference {
                                LDPR_PREVAILING_DEF
                            } else if dynamic {
                                LDPR_PREVAILING_DEF_IRONLY_EXP
                            } else {
                                LDPR_PREVAILING_DEF_IRONLY
                            }]
                        );
                    }
                }
            }
        }
    }
    let library = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &versioned, true).unwrap();
    let mut hidden = claim(LDPK_UNDEF);
    hidden.symbols[0].visibility = 2;
    let mut native = NativeSymbols::default();
    preserve_definitions(&[RawInput::Dso(Box::new(library))], &[0], &[claim(LDPK_DEF), hidden], &mut native);
    assert!(native.references.is_empty(), "a hidden declaration does not add a regular reference");
    assert!(native.dynamic.is_empty(), "a hidden declaration merges visibility into the default definition");
}

#[test]
fn unneeded_section_provider_does_not_publish_an_ir_weak_definition_as_dynamic() {
    let storage = LinkStorage::new();
    let image = section_image(b"VER");
    for conditional in [false, true] {
        let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &image, conditional).unwrap();
        let inputs = [RawInput::Dso(Box::new(dso))];
        let claims = [claim(LDPK_WEAKDEF)];
        let mut native = NativeSymbols::default();
        if !conditional {
            native.dynamic.insert(b"f");
        }
        preserve_definitions(&inputs, &[1], &claims, &mut native);
        assert_eq!(native.dynamic.contains(b"f".as_slice()), !conditional);
        assert!(native.references.is_empty());
    }
}

#[test]
fn first_ir_insertion_keeps_libraries_eligible_for_later_ir_references() {
    let storage = LinkStorage::new();
    let plain = image(false);
    for early_ir in [false, true] {
        let library = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &plain, true).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(library))];
        let mut late = claim(LDPK_UNDEF);
        late.position = Place::at(3);
        let mut claims = vec![late];
        if early_ir {
            let mut early = claim(LDPK_DEF);
            early.symbols[0].name = b"unrelated".to_vec();
            claims.push(early);
        }
        preserve_at(&mut inputs, &[b"f"], Some((&[2], None, &claims)));
        let RawInput::Dso(library) = &inputs[0] else { panic!("not DSO") };
        assert_eq!(library.defs.contains_key(b"f".as_slice()), early_ir);
    }
}

#[test]
fn unrelated_ir_does_not_reopen_a_native_uses_settled_default_version_alias() {
    let storage = LinkStorage::new();
    let versioned = section_image(b"VER");
    let plain = image(false);
    for first_versioned in [false, true] {
        for later_versioned in [false, true] {
            for original_ir in [false, true] {
                let first = SharedObject::parse(
                    &storage,
                    "first.so".into(),
                    "first.so",
                    if first_versioned { &versioned } else { &plain },
                    true,
                )
                .unwrap();
                let later = SharedObject::parse(
                    &storage,
                    "later.so".into(),
                    "later.so",
                    if later_versioned { &versioned } else { &plain },
                    false,
                )
                .unwrap();
                let mut inputs = [RawInput::Dso(Box::new(first)), RawInput::Dso(Box::new(later))];
                let mut file = claim(if original_ir { LDPK_UNDEF } else { LDPK_DEF });
                if !original_ir {
                    file.symbols[0].name = b"unrelated".to_vec();
                }
                let claims = [file];
                let references = if original_ir { vec![b"f".as_slice()] } else { Vec::new() };
                let mut native = NativeSymbols::default();
                native.references.insert(b"f");
                preserve_with_native_history(&mut inputs, &references, Some((&[1, 3], None, &claims)), &[], &native);
                let RawInput::Dso(first) = &inputs[0] else { unreachable!() };
                let expected = if original_ir {
                    !first_versioned || later_versioned
                } else {
                    !(first_versioned || later_versioned)
                };
                assert_eq!(
                    first.defs.contains_key(b"f".as_slice()),
                    expected,
                    "first versioned={first_versioned}, later versioned={later_versioned}, original IR={original_ir}"
                );
                assert_eq!(first.defs.contains_key(b"f@VER".as_slice()), first_versioned);
            }
        }
    }
}

#[test]
fn discarded_libraries_before_ir_cannot_answer_later_native_only_names() {
    let storage = LinkStorage::new();
    let plain = image(false);
    for (conditional, same_group) in [(true, false), (true, true), (false, false)] {
        let library = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &plain, conditional).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(library))];
        let mut unrelated = claim(LDPK_DEF);
        unrelated.position = Place::at(2);
        unrelated.symbols[0].name = b"unrelated".to_vec();
        let ranks = if same_group { [0, 1, 1] } else { [0, 1, 2] };
        preserve_at(&mut inputs, &[], Some((&[1], Some(&ranks), &[unrelated])));
        let RawInput::Dso(library) = &inputs[0] else { panic!("not DSO") };
        assert_eq!(library.defs.contains_key(b"f".as_slice()), !conditional || same_group);
    }
}

#[test]
fn late_retention_and_weak_ir_do_not_restore_displaced_default_aliases() {
    let storage = LinkStorage::new();
    let versioned = image(true);
    for late_retained in [false, true] {
        for kind in [LDPK_UNDEF, LDPK_WEAKUNDEF] {
            let first =
                SharedObject::parse(&storage, "first.so".into(), "first.so", &versioned, !late_retained).unwrap();
            let later = SharedObject::parse(&storage, "later.so".into(), "later.so", &versioned, false).unwrap();
            let mut inputs = [RawInput::Dso(Box::new(first)), RawInput::Dso(Box::new(later))];
            let claims = [claim(kind)];
            let references = if kind == LDPK_UNDEF { vec![b"f".as_slice()] } else { Vec::new() };
            preserve_with_history(
                &mut inputs,
                &references,
                Some((&[1, 2], None, &claims)),
                if late_retained { &[1] } else { &[] },
            );
            let RawInput::Dso(first) = &inputs[0] else { panic!("not DSO") };
            assert!(!first.defs.contains_key(b"f".as_slice()));
            assert!(first.defs.contains_key(b"f@VER".as_slice()));
            assert_eq!(first.as_needed, !late_retained, "alias pruning does not change dependency retention");
        }
    }
}
