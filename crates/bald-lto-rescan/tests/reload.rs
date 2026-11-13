use bald_dynamic::SharedObject;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_lto_abi::{CommonProvider, IrFacts, LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_rescan::reload::{preserve, preserve_with_roots, record_shared, reopen_commons};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, Winner};

fn claimed(kind: u8, position: usize) -> ClaimedFile<'static> {
    ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Place::at(position),
        symbols: vec![PluginSym { name: b"ir_hook".to_vec(), kind, visibility: 0, size: 0, has_comdat: false }],
        excluded: false,
    }
}

fn library_image() -> Vec<u8> {
    let mut bytes = vec![0; 392];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 4)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[320..328].copy_from_slice(b"\0target\0");
    for (index, kind, flags, offset, size, link, entry) in
        [(1, 3u32, 0u64, 320u64, 8u64, 0u32, 0u64), (2, 11, 2, 336, 48, 1, 24), (3, 1, 3, 384, 8, 0, 0)]
    {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    bytes[360..364].copy_from_slice(&1u32.to_le_bytes());
    bytes[364] = 0x11;
    bytes[366..368].copy_from_slice(&3u16.to_le_bytes());
    bytes[376..384].copy_from_slice(&8u64.to_le_bytes());
    bytes
}

fn object_image(undefined: bool, weak: bool) -> Vec<u8> {
    let mut bytes = library_image();
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    // Reuse the target string table for section names, with empty names.
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[196..200].copy_from_slice(&2u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[364] = if weak { 0x21 } else { 0x11 };
    bytes[366..368].copy_from_slice(&(if undefined { 0u16 } else { 3 }).to_le_bytes());
    bytes
}

#[test]
fn later_native_definition_and_strong_use_retain_only_a_reloadable_library() {
    for (first_ir, definition_at, weak_reference, expected) in
        [(0, 2, false, true), (4, 2, false, false), (0, 0, false, false), (0, 2, true, false)]
    {
        let storage = LinkStorage::new();
        let image = library_image();
        let definition = object_image(false, false);
        let reference = object_image(true, weak_reference);
        let definition = parse_object(&storage, "definition.o", &definition).unwrap();
        let reference = parse_object(&storage, "reference.o", &reference).unwrap();
        let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, true).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(dso)), RawInput::Object(definition), RawInput::Object(reference)];
        let mut native = NativeSymbols::default();
        native.record(LazySym::StrongDef(b"target"), "definition.o", Place::at(definition_at), true);
        native.record(
            if weak_reference { LazySym::WeakUndef(b"target") } else { LazySym::StrongUndef(b"target") },
            "reference.o",
            Place::at(3),
            true,
        );
        preserve(&mut inputs, &[1, definition_at, 3], &[claimed(LDPK_DEF, first_ir)], &[], &mut native, &mut None);
        let RawInput::Dso(dso) = &inputs[0] else { unreachable!() };
        assert_eq!(!dso.as_needed, expected);
        assert!(native.defines(b"target", false), "regular binding is unchanged");
    }
}

#[test]
fn only_libraries_after_the_first_claim_reload_over_native_common() {
    for before in [false, true] {
        for as_needed in [false, true] {
            for strong in [false, true] {
                let storage = LinkStorage::new();
                let image = library_image();
                let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, as_needed).unwrap();
                let mut inputs = [RawInput::Dso(Box::new(dso))];
                let mut native = NativeSymbols::default();
                let symbol = if strong { LazySym::StrongDef(b"target") } else { LazySym::Common(b"target") };
                native.record(symbol, "native.o", Place::at(4), true);
                let mut facts = None;
                preserve(
                    &mut inputs,
                    &[if before { 0 } else { 2 }],
                    &[claimed(LDPK_DEF, 1)],
                    &[],
                    &mut native,
                    &mut facts,
                );
                let reloads = !before && !strong;
                assert_eq!(native.common_bindings.len(), usize::from(reloads));
                if reloads {
                    assert!(
                        matches!(&native.common_bindings[0].provider, CommonProvider::Dynamic { library } if library == "data.so")
                    );
                }
                let RawInput::Dso(dso) = &inputs[0] else { unreachable!() };
                assert_eq!(dso.as_needed, as_needed && !reloads);
            }
        }
    }
}

#[test]
fn weak_ir_definition_remains_settled_without_a_shared_library() {
    let mut native = NativeSymbols::default();
    let mut facts = None;
    preserve(&mut [], &[], &[claimed(LDPK_WEAKDEF, 1)], &[], &mut native, &mut facts);
    assert_eq!(facts.unwrap().definitions, [(b"ir_hook".to_vec(), 0)]);
}

#[test]
fn needed_duplicate_is_skipped_only_when_it_is_the_original_ir_provider() {
    for reverse in [false, true] {
        for dependency in [false, true] {
            let storage = LinkStorage::new();
            let image = library_image();
            let mut parent = SharedObject::parse(&storage, "parent.so".into(), "parent.so", &image, false).unwrap();
            parent.defs.map_mut().clear();
            // retain_shared kept this originally as-needed library for IR demand.
            parent.common_checked = true;
            if dependency {
                parent.needed.push(b"child.so");
            }
            let child = SharedObject::parse(&storage, "child.so".into(), "child.so", &image, false).unwrap();
            let mut inputs = if reverse {
                [RawInput::Dso(Box::new(child)), RawInput::Dso(Box::new(parent))]
            } else {
                [RawInput::Dso(Box::new(parent)), RawInput::Dso(Box::new(child))]
            };
            let mut native = NativeSymbols::default();
            let mut facts = None;
            preserve(&mut inputs, &[2, 3], &[claimed(LDPK_DEF, 1)], &[b"target"], &mut native, &mut facts);
            let reopened = facts.as_ref().map_or(&[][..], |facts| facts.reload_undefined.as_slice());
            assert_eq!(reopened.len(), usize::from(dependency && !reverse));
            if !reopened.is_empty() {
                assert_eq!(reopened, &[(b"target".to_vec(), "child.so".to_string())]);
            }
            assert!(
                inputs
                    .iter()
                    .any(|input| matches!(input, RawInput::Dso(dso) if dso.defs.contains_key(b"target".as_slice())))
            );
        }
    }
}

#[test]
fn only_retained_conditional_libraries_acquired_a_dependency_before_reload() {
    for (label, common_checked, as_needed, ir_demand, expected) in [
        ("retained before codegen", true, false, false, 1),
        ("retained for IR demand", true, true, true, 1),
        ("discarded as-needed", true, true, false, 0),
        ("unconditional", false, false, true, 0),
    ] {
        let storage = LinkStorage::new();
        let image = library_image();
        let mut parent = SharedObject::parse(&storage, "parent.so".into(), "parent.so", &image, as_needed).unwrap();
        let definition = parent.defs.map_mut().remove(b"target".as_slice()).unwrap();
        parent.defs.map_mut().insert(b"parent_hook", definition);
        parent.common_checked = common_checked;
        parent.needed.push(b"child.so");
        let child = SharedObject::parse(&storage, "child.so".into(), "child.so", &image, false).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(parent)), RawInput::Dso(Box::new(child))];
        let mut native = NativeSymbols::default();
        let mut facts = Some(Box::new(IrFacts {
            shared_definitions: vec![b"target".to_vec(), b"unrelated".to_vec()],
            ..Default::default()
        }));
        let references: &[&[u8]] = if ir_demand { &[b"target", b"parent_hook"] } else { &[b"target"] };
        preserve(&mut inputs, &[2, 3], &[claimed(LDPK_DEF, 1)], references, &mut native, &mut facts);
        assert_eq!(facts.as_ref().map_or(0, |facts| facts.reload_undefined.len()), expected, "{label}");
        let shared = &facts.as_ref().unwrap().shared_definitions;
        assert_eq!(shared.iter().any(|name| name == b"target"), expected == 0, "{label}");
        assert!(shared.iter().any(|name| name == b"unrelated"), "{label}");
    }
}

#[test]
fn common_reopens_an_earlier_library_only_after_an_ordinary_ir_weak_definition() {
    for (weak_kind, probed, weak_at, common_at, expected) in [
        (LDPK_WEAKDEF, false, 2, 3, true),
        (LDPK_WEAKDEF, false, 3, 2, false),
        (LDPK_WEAKDEF, true, 2, 3, false),
        (LDPK_DEF, false, 2, 3, false),
    ] {
        let storage = LinkStorage::new();
        let image = library_image();
        let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, true).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(dso))];
        let mut weak = claimed(weak_kind, weak_at);
        weak.probed = probed;
        weak.symbols[0].name = b"target".to_vec();
        let mut common = claimed(LDPK_COMMON, common_at);
        common.symbols[0].name = b"target".to_vec();
        let mut native = NativeSymbols::default();
        reopen_commons(&mut inputs, &[1], &[weak, common], &mut native);
        let RawInput::Dso(dso) = &inputs[0] else { unreachable!() };
        assert_eq!(!dso.as_needed, expected);
        assert_eq!(native.dynamic_commons.contains(b"target".as_slice()), expected);
        assert_eq!(native.common_bindings.len(), usize::from(expected));
    }
}

#[test]
fn needed_dependency_releases_provisional_ir_retention() {
    let storage = LinkStorage::new();
    let image = library_image();
    let mut parent = SharedObject::parse(&storage, "parent.so".into(), "parent.so", &image, false).unwrap();
    parent.defs.map_mut().clear();
    parent.common_checked = true;
    parent.needed.push(b"child.so");
    let mut child = SharedObject::parse(&storage, "child.so".into(), "child.so", &image, false).unwrap();
    child.common_checked = true;
    let mut inputs = [RawInput::Dso(Box::new(parent)), RawInput::Dso(Box::new(child))];
    let mut native = NativeSymbols::default();
    let mut facts = None;
    preserve(&mut inputs, &[2, 3], &[claimed(LDPK_DEF, 1)], &[b"target"], &mut native, &mut facts);
    let RawInput::Dso(child) = &inputs[1] else { unreachable!() };
    assert!(child.as_needed, "surviving generated or native references decide retention again");
    assert!(child.defs.contains_key(b"target".as_slice()), "runtime definitions remain available");
    assert_eq!(facts.unwrap().reload_undefined, [(b"target".to_vec(), "child.so".into())]);
}

#[test]
fn an_already_needed_library_reloads_over_common_after_an_ir_weak_definition() {
    for (weak_first, library_at, reloaded) in [(false, 1, false), (true, 1, true), (true, 3, false)] {
        let storage = LinkStorage::new();
        let image = library_image();
        let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, false).unwrap();
        let mut native = NativeSymbols::default();
        record_shared(&mut native, &dso);
        native.common_history.entry(b"target").or_default();
        native
            .common_bindings
            .push(bald_lto_abi::CommonBinding { name: b"target".to_vec(), provider: CommonProvider::Common });
        let mut inputs = [RawInput::Dso(Box::new(dso))];
        let mut first = claimed(if weak_first { LDPK_WEAKDEF } else { LDPK_DEF }, 2);
        if weak_first {
            first.symbols[0].name = b"target".to_vec();
        }
        let mut common = claimed(LDPK_COMMON, 4);
        common.symbols[0].name = b"target".to_vec();
        reopen_commons(&mut inputs, &[library_at], &[first, common], &mut native);
        assert_eq!(native.common_winners.get(b"target".as_slice()), reloaded.then_some(&Winner::Dynamic));
        let [binding] = native.common_bindings.as_slice() else { panic!("one authoritative binding") };
        assert_eq!(matches!(binding.provider, CommonProvider::Dynamic { .. }), reloaded);
    }
}

#[test]
fn an_explicit_root_preserves_the_shared_provider_after_its_ir_common_disappears() {
    for forced in [false, true] {
        for weak in [false, true] {
            let storage = LinkStorage::new();
            let mut image = library_image();
            if weak {
                image[364] = 0x21;
            }
            let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, true).unwrap();
            let mut inputs = [RawInput::Dso(Box::new(dso))];
            let mut common = claimed(LDPK_COMMON, 3);
            common.symbols[0].name = b"target".to_vec();
            let claims = [claimed(LDPK_DEF, 0), common];
            let roots: &[&[u8]] = if forced { &[b"target"] } else { &[] };
            let mut native = NativeSymbols::default();
            preserve_with_roots(&mut inputs, &[2], &claims, &[], roots.iter().copied(), &mut native, &mut None);
            let RawInput::Dso(dso) = &inputs[0] else { unreachable!() };
            let retained = forced && !weak;
            assert_eq!(!dso.as_needed, retained);
            assert_eq!(native.common_bindings.len(), usize::from(retained));
            assert_eq!(native.common_winners.get(b"target".as_slice()), retained.then_some(&Winner::Dynamic));
            if retained {
                assert!(matches!(
                    &native.common_bindings[0].provider,
                    CommonProvider::Dynamic { library } if library == "data.so"
                ));
            }
        }
    }
}

#[test]
fn only_an_original_weak_ir_reference_before_the_library_reopens_a_later_common() {
    for (reference_at, library_at, common_at, visibility, probed, retained) in [
        (0, 1, 2, 0, false, true),
        (2, 1, 3, 0, false, false),
        (0, 3, 2, 0, false, false),
        (0, 1, 2, 2, false, false),
        (0, 1, 2, 0, true, false),
    ] {
        let storage = LinkStorage::new();
        let image = library_image();
        let dso = SharedObject::parse(&storage, "data.so".into(), "data.so", &image, true).unwrap();
        let mut inputs = [RawInput::Dso(Box::new(dso))];
        let mut reference = claimed(LDPK_WEAKUNDEF, reference_at);
        reference.symbols[0].name = b"target".to_vec();
        reference.symbols[0].visibility = visibility;
        reference.probed = probed;
        let mut common = claimed(LDPK_COMMON, common_at);
        common.symbols[0].name = b"target".to_vec();
        let mut native = NativeSymbols::default();
        preserve(&mut inputs, &[library_at], &[reference, common], &[], &mut native, &mut None);
        let RawInput::Dso(dso) = &inputs[0] else { unreachable!() };
        assert_eq!(
            !dso.as_needed, retained,
            "reference={reference_at} library={library_at} common={common_at} visibility={visibility} probed={probed}"
        );
        assert_eq!(native.common_winners.get(b"target".as_slice()), retained.then_some(&Winner::Dynamic));
        assert_eq!(native.common_bindings.len(), usize::from(retained));
        if retained {
            assert!(
                matches!(&native.common_bindings[0].provider, CommonProvider::Dynamic { library } if library == "data.so")
            );
        }
    }
}

#[test]
fn relocated_strong_ir_demand_reopens_only_its_later_retained_shared_binding() {
    for first in [0, 2] {
        for provider in [1, 3] {
            for conditional in [false, true] {
                for weak in [false, true] {
                    for visibility in [0, 2] {
                        let storage = LinkStorage::new();
                        let image = library_image();
                        let dso =
                            SharedObject::parse(&storage, "data.so".into(), "data.so", &image, conditional).unwrap();
                        let mut inputs = [RawInput::Dso(Box::new(dso))];
                        let mut reference = claimed(if weak { LDPK_WEAKUNDEF } else { bald_lto_abi::LDPK_UNDEF }, 2);
                        reference.symbols[0].name = b"target".to_vec();
                        reference.symbols[0].visibility = visibility;
                        let claims = [claimed(LDPK_DEF, first), reference];
                        let mut native = NativeSymbols::default();
                        native.dynamic.insert(b"target");
                        let mut facts = Some(Box::new(IrFacts {
                            shared_definitions: vec![b"target".to_vec()],
                            ..Default::default()
                        }));
                        preserve(&mut inputs, &[provider], &claims, &[b"target"], &mut native, &mut facts);
                        let reopened = first == 0 && provider == 3 && !conditional && !weak && visibility == 0;
                        assert_eq!(
                            !facts.as_ref().unwrap().replayed_shared.is_empty(),
                            reopened,
                            "first={first} provider={provider} conditional={conditional} weak={weak} visibility={visibility}"
                        );
                        assert_eq!(facts.as_ref().unwrap().shared_definitions, [b"target".to_vec()]);
                        if reopened {
                            assert_eq!(
                                facts.as_ref().unwrap().replayed_shared,
                                [(b"target".to_vec(), "data.so".into())]
                            );
                        }
                        assert!(native.dynamic.contains(b"target".as_slice()));
                    }
                }
            }
        }
    }
}
