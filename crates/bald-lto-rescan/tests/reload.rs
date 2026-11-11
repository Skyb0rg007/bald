use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_lto_abi::{CommonProvider, IrFacts, LDPK_DEF, LDPK_WEAKDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_rescan::reload::preserve;
use bald_lto_resolution::{ClaimedFile, NativeSymbols};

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
            parent.defs.clear();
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
        let definition = parent.defs.remove(b"target".as_slice()).unwrap();
        parent.defs.insert(b"parent_hook", definition);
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
