//! Custom sections of raw objects: COMDAT selection and relocated offsets
//! through final and partial links.

use bald_test_support_wasm_objects::{
    I32_RESULT, LINKERS, Linker, Object, PAD, PRODUCER_SEQUENCES, Scratch, cat, custom, custom_index, execute, name,
    parts, read_u, relocate, relocate_custom, symbols, u, write,
};
use std::path::Path;

/// Discarded custom COMDAT units stay discarded through each sequence of
/// partial links by bald and wasm-ld, and when the loser arrives later.
#[test]
fn partial_links_keep_custom_section_comdats() {
    let Some(t) = Scratch::new(&[], true) else { return };
    let a = t.comdat("metadata-a", b"A", "first");
    let b = t.comdat("metadata-b", b"B", "second");
    let losing = t.comdat("metadata-losing", b"X", "first");
    let ordinary = t.object("ordinary", &Object { custom: &[("metadata", b"C")], ..Object::default() });
    for stages in PRODUCER_SEQUENCES {
        let objects = t.partials(&[a.clone(), b.clone(), ordinary.clone(), losing.clone()], stages);
        for linker in LINKERS {
            let out = t.link_with(linker, &objects, &[], "final.wasm");
            assert_eq!(custom(&out, "metadata"), b"ABC", "{stages:?} then {linker:?}");
            assert_eq!(execute(&out, "true", "{}"), true);
        }
    }
    let partial = t.link(&[a, b, ordinary], &["-r"], "metadata.o");
    let partial = t.link(&[partial], &["-r"], "metadata-again.o");
    let out = t.link(&[partial, losing], &[], "out.wasm");
    assert_eq!(custom(&out, "metadata"), b"ABC");
}

/// Signed LEB, encoded independently of the linker's helpers.
fn sleb(mut value: i64) -> Vec<u8> {
    let mut encoded = Vec::new();
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        let done = (value == 0 && byte < 64) || (value == -1 && byte >= 64);
        encoded.push(if done { byte } else { byte | 128 });
        if done {
            return encoded;
        }
    }
}

/// Addends are address values, including positions outside the section; the
/// relocation field itself must remain inside its custom payload.
#[test]
fn section_offset_addends_cross_signed_leb_boundaries_through_partial_links() {
    let Some(t) = Scratch::new(&[], true) else { return };
    for addend in [-129i64, -128, -1, 0, 1, 127, 128, 129, 16383, 16384] {
        for size in [0, 1, 127, 128, 129] {
            let line = vec![b'x'; size];
            let obj = t.object(
                "offset",
                &Object { custom: &[(".debug_info", &[0; 4]), (".debug_line", &line)], ..Object::default() },
            );
            symbols(&obj, &[cat(&[b"\x03\x02", &u(custom_index(&obj, ".debug_line"))])]);
            relocate_custom(&obj, ".debug_info", &[&cat(&[b"\x09\0\0", &sleb(addend)])]);
            for linker in LINKERS {
                let depths: &[usize] = if linker == Linker::Lld && size == 0 { &[0] } else { &[0, 1, 2] };
                for &depth in depths {
                    let mut objects = vec![obj.clone()];
                    for stage in 0..depth {
                        objects = vec![t.link_with(linker, &objects, &["-r"], &format!("offset-{stage}.o"))];
                    }
                    let out = t.link_with(linker, &objects, &[], "out.wasm");
                    let field = u32::from_le_bytes(custom(&out, ".debug_info").try_into().unwrap());
                    assert_eq!(field, addend as u32, "addend {addend}, size {size}, {linker:?}, depth {depth}");
                }
            }
        }
    }
}

/// The CODE payload offset of the body of the exported function `target`.
fn target_start(out: &Path) -> u32 {
    let sections = parts(out);
    let exports = &sections.iter().find(|(k, _)| *k == 7).unwrap().1;
    let (count, mut pos) = read_u(exports, 0);
    let mut target = None;
    for _ in 0..count {
        let (length, start) = read_u(exports, pos);
        let label = &exports[start..start + length as usize];
        let kind = exports[start + length as usize];
        let (index, next) = read_u(exports, start + length as usize + 1);
        pos = next;
        if label == b"target" {
            assert_eq!(kind, 0);
            target = Some(index);
        }
    }
    let target = target.expect("exported target");
    let code = &sections.iter().find(|(k, _)| *k == 10).unwrap().1;
    let (count, mut pos) = read_u(code, 0);
    assert!(target < count);
    for index in 0..count {
        let (length, start) = read_u(code, pos);
        if index == target {
            return start as u32;
        }
        pos = start + length as usize;
    }
    unreachable!()
}

/// A synthetic constructor may precede target, so its index comes from the
/// exports.
#[test]
fn function_offsets_match_wasm_ld_with_compressed_relocations() {
    let Some(t) = Scratch::new(&[], true) else { return };
    for length in [0, 120, 127, 128, 16380] {
        let body = cat(&[b"\0", &vec![1; length], b"\x0b"]);
        let obj = t.object(
            "code-offset",
            &Object {
                types: &[b"\x60\0\0"],
                functions: &[("target", 0, &body)],
                custom: &[("offsets", &[0; 4])],
                ..Object::default()
            },
        );
        relocate_custom(&obj, "offsets", &[b"\x08\0\0\0"]);
        for compressed in [false, true] {
            let mut flags = vec!["--no-gc-sections", "--export=target"];
            if compressed {
                flags.extend(["--compress-relocations", "--strip-debug"]);
            }
            let observed: Vec<_> = LINKERS
                .iter()
                .rev()
                .map(|&linker| {
                    let out =
                        t.link_with(linker, std::slice::from_ref(&obj), &flags, &format!("{linker:?}-offset.wasm"));
                    let field = u32::from_le_bytes(custom(&out, "offsets").try_into().unwrap());
                    let start = target_start(&out);
                    assert_eq!(field, start, "{linker:?} length {length} compressed {compressed}");
                    assert_eq!(execute(&out, "true", "{}"), true);
                    (field, start)
                })
                .collect();
            assert_eq!(observed[0], observed[1], "length {length} compressed {compressed}");
        }
    }
    let obj =
        t.object("bad-field", &Object { custom: &[("offsets", &[0; 4]), (".debug_line", b"x")], ..Object::default() });
    symbols(&obj, &[cat(&[b"\x03\x02", &u(custom_index(&obj, ".debug_line"))])]);
    relocate_custom(&obj, "offsets", &[b"\x09\x01\0\0"]);
    t.link_error(&[obj], &[]);
}

/// The little-endian value of the custom section `label` of `path`.
fn field(path: &Path, label: &str) -> u64 {
    let mut value = [0; 8];
    let bytes = custom(path, label);
    value[..bytes.len()].copy_from_slice(&bytes);
    u64::from_le_bytes(value)
}

#[test]
fn section_offsets_in_data_survive_partial_and_incremental_partial_links() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let a = t.object("prefix", &Object { custom: &[(".debug_line", b"abcd")], ..Object::default() });
    let b = t.object(
        "suffix",
        &Object {
            data: &[(Some("offset"), ".data", 0, &[0; 4], false)],
            custom: &[(".debug_line", b"efgh")],
            ..Object::default()
        },
    );
    let index = custom_index(&b, ".debug_line");
    symbols(&b, &[cat(&[b"\x01\0", &name("offset"), b"\0\0\x04"]), cat(&[b"\x03\x02", &u(index)])]);
    relocate(&b, 11, &[b"\x09\x06\x01\0"]);
    let read = "new DataView(e.memory.buffer).getUint32(e.offset.value,true)";
    for rounds in 0..3 {
        let mut objects = vec![a.clone(), b.clone()];
        for i in 0..rounds {
            objects = vec![t.link(&objects, &["-r"], &format!("offsets-{i}.o"))];
        }
        let out = t.link(&objects, &["--export=offset"], "out.wasm");
        assert_eq!(execute(&out, read, "{}"), 4, "rounds {rounds}");
    }
    let flags = ["-r", "--incremental"];
    t.warm(&[a.clone(), b.clone()], &flags, "cached-offsets");
    let edited: Vec<_> = parts(&b)
        .into_iter()
        .map(|(k, p)| if k == 11 { (k, cat(&[&p[..p.len() - 4], b"\x55\0\0\0"])) } else { (k, p) })
        .collect();
    write(&b, &edited);
    let (partial, _) = t.warm(&[a, b], &flags, "cached-offsets");
    let out = t.link(&[partial], &["--export=offset"], "out.wasm");
    assert_eq!(execute(&out, read, "{}"), 4);
}

#[test]
fn function_offsets_can_wrap_below_the_section_start() {
    let Some(t) = Scratch::new(&[], false) else { return };
    // Compression strips debug, so the relocation is in ordinary metadata.
    let modes: [&[&str]; 3] = [&[], &["--emit-relocs"], &["--compress-relocations", "--strip-debug"]];
    for (kind, width) in [(8u8, 4), (22, 8)] {
        for flags in modes {
            let flags = [&["--export=run"], flags].concat();
            let metadata = vec![0; width];
            let spec = Object {
                types: &[b"\x60\0\0"],
                functions: &[("run", 0, b"\0\x0b")],
                custom: &[("metadata", &metadata)],
                ..Object::default()
            };
            let obj = t.object("function-offset", &spec);
            relocate_custom(&obj, "metadata", &[&[kind, 0, 0, 0x70]]);
            let actual = field(&t.link(&[obj], &flags, "out.wasm"), "metadata");
            let obj = t.object("function-offset", &spec);
            relocate_custom(&obj, "metadata", &[&[kind, 0, 0, 0]]);
            let base = field(&t.link(&[obj], &flags, "out.wasm"), "metadata");
            let mask = if width == 8 { u64::MAX } else { u64::from(u32::MAX) };
            assert_eq!(actual, base.wrapping_sub(16) & mask, "kind {kind} {flags:?}");
        }
    }
}

#[test]
fn debug_relocations_to_discarded_custom_comdats_are_tombstoned() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let a = t.comdat("winner", b"A", "group");
    let b = t.comdat("loser", b"B", "group");
    let index = custom_index(&b, "metadata");
    let mut sections = parts(&b);
    sections.push((0, cat(&[&name(".debug_info"), &[0; 4]])));
    write(&b, &sections);
    symbols(&b, &[cat(&[b"\x03\x02", &u(index)])]);
    relocate_custom(&b, ".debug_info", &[b"\x09\0\0\0"]);
    for flags in [&[][..], &["--emit-relocs"]] {
        let out = t.link(&[a.clone(), b.clone()], flags, "out.wasm");
        assert_eq!(custom(&out, ".debug_info"), [0xff; 4], "{flags:?}");
        assert_eq!(custom(&out, "metadata"), b"A", "{flags:?}");
    }
}

/// A TYPE_INDEX relocation in a kept custom section names an output type.
#[test]
fn custom_section_type_relocations_keep_their_types() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object("custom", &Object { types: &[I32_RESULT], custom: &[("type_refs", PAD)], ..Object::default() });
    relocate_custom(&obj, "type_refs", &[b"\x06\0\0"]);
    let out = t.link(&[obj], &["--keep-section=type_refs"], "out.wasm");
    let count = parts(&out).iter().find(|(kind, _)| *kind == 1).map(|(_, payload)| read_u(payload, 0).0).unwrap();
    assert!(read_u(&custom(&out, "type_refs"), 0).0 < count);
}
