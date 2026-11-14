use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_link_lto_generated::deferred;
use bald_lto_abi::{
    LDPK_DEF, LDPK_UNDEF, LDPK_WEAKUNDEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP, PluginSym,
};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};

// An ELF64 DSO with one absolute provider and actual undefined FUNC references.
fn library(provider: &[u8], references: &[&[u8]]) -> Vec<u8> {
    let mut strings = vec![0];
    let mut offsets = Vec::new();
    for name in std::iter::once(provider).chain(references.iter().copied()) {
        offsets.push(strings.len() as u32);
        strings.extend_from_slice(name);
        strings.push(0);
    }
    let strings_at = 256;
    let symbols_at = (strings_at + strings.len()).next_multiple_of(8);
    let symbols_size = (references.len() + 2) * 24;
    let mut bytes = vec![0; symbols_at + symbols_size];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 3)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, kind, flags, at, size, link, align, width) in
        [(1, 3u32, 0u64, strings_at, strings.len(), 0u32, 1u64, 0u64), (2, 11, 2, symbols_at, symbols_size, 1, 8, 24)]
    {
        let header = 64 + index * 64;
        bytes[header + 4..header + 8].copy_from_slice(&kind.to_le_bytes());
        for (field, value) in [(8, flags), (24, at as u64), (32, size as u64), (48, align), (56, width)] {
            bytes[header + field..header + field + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[header + 40..header + 44].copy_from_slice(&link.to_le_bytes());
    }
    bytes[strings_at..strings_at + strings.len()].copy_from_slice(&strings);
    for (index, offset) in offsets.iter().enumerate() {
        let at = symbols_at + (index + 1) * 24;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 4] = 0x12;
        if index == 0 {
            bytes[at + 6..at + 8].copy_from_slice(&0xfff1u16.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        }
    }
    bytes
}
fn claim(at: usize, name: &[u8], kind: u8, visibility: u8, excluded: bool) -> ClaimedFile<'static> {
    let mut file = ClaimedFile {
        handle: at,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Default::default(),
        excluded,
        symbols: vec![PluginSym { name: name.to_vec(), kind, visibility, size: 0, has_comdat: false }],
    };
    file.position.index = at;
    file
}
#[test]
fn original_strong_callback_reads_preserve_exportability_without_adding_regular_roots() {
    let storage = LinkStorage::new();
    let bytes = library(b"provider", &[b"cb", b"other"]);
    let mut count = 0;
    for (registered, probed) in [(false, false), (false, true), (true, false), (true, true)] {
        for (kind, at) in [(LDPK_UNDEF, 1), (LDPK_UNDEF, 4), (LDPK_UNDEF, 7), (LDPK_WEAKUNDEF, 1)] {
            for visibility in [0, 1, 2, 3] {
                for excluded in [false, true] {
                    for external_provider in [false, true] {
                        let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &bytes, true).unwrap();
                        let inputs = [RawInput::Dso(Box::new(dso))];
                        let mut read = claim(at, if external_provider { b"provider" } else { b"cb" }, kind, 0, false);
                        read.handle = 0;
                        read.probed = probed;
                        let mut definition = claim(6, b"cb", LDPK_DEF, visibility, excluded);
                        definition.handle = 1;
                        let claims = [read, definition];
                        let mut native = NativeSymbols::default();
                        if registered {
                            native.shared_references.insert(b"cb", 4);
                        }
                        let undefined = if external_provider { vec![b"provider".as_slice()] } else { vec![] };
                        deferred::references(&inputs, (&[4], None, &claims), &undefined, &mut native);
                        let retained = kind == LDPK_UNDEF && at < 4 && (external_provider || (registered && !probed));
                        assert_eq!(
                            native.dynamic.contains(b"cb".as_slice()),
                            retained,
                            "registered={registered} kind={kind} at={at} provider={external_provider}"
                        );
                        assert!(native.references.is_empty(), "an IR declaration is not a regular/native root");
                        assert!(
                            !native.dynamic.contains(b"other".as_slice()) || external_provider,
                            "one callback read must not preserve unrelated callbacks"
                        );
                        let options = ResolutionOptions {
                            exports_all: false,
                            preserve_all: false,
                            allow_multiple_definitions: false,
                            duplicate_warnings: None,
                            lld: false,
                            comdats: None,
                            demangle: false,
                            version_script: None,
                            dynamic_list: None,
                        };
                        let result = build_resolutions(&claims, &native, options).unwrap();
                        assert_eq!(
                            result.values[1].1,
                            [if retained && !excluded && matches!(visibility, 0 | 3) {
                                LDPR_PREVAILING_DEF_IRONLY_EXP
                            } else {
                                LDPR_PREVAILING_DEF_IRONLY
                            }]
                        );
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 256);
}
#[test]
fn a_callback_read_does_not_demand_another_dsos_definition_or_callbacks() {
    let storage = LinkStorage::new();
    let first = library(b"provider", &[b"cb"]);
    let second = library(b"cb", &[b"other"]);
    let a = SharedObject::parse(&storage, "a.so".into(), "a.so", &first, true).unwrap();
    let b = SharedObject::parse(&storage, "b.so".into(), "b.so", &second, true).unwrap();
    let inputs = [RawInput::Dso(Box::new(a)), RawInput::Dso(Box::new(b))];
    let claims = [
        claim(1, b"cb", LDPK_UNDEF, 0, false),
        claim(6, b"cb", LDPK_DEF, 0, false),
        claim(7, b"other", LDPK_DEF, 0, false),
    ];
    let mut native = NativeSymbols::default();
    native.shared_references.insert(b"cb", 4);
    native.shared_references.insert(b"other", 5);
    deferred::references(&inputs, (&[4, 5], None, &claims), &[], &mut native);
    assert!(native.dynamic.contains(b"cb".as_slice()));
    assert!(!native.dynamic.contains(b"other".as_slice()));
    assert!(native.references.is_empty());
}
