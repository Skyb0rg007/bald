use bald_macho_dyld::WeakBind;
use bald_macho_ids::OutputSegmentId;
use bald_macho_incr_image::{image::OutputImage, overlay::Overlay};
use bald_macho_incr_tables::weak::{mark_header, restream};
use bald_macho_incr_tables::{classic::decode_weak_binds, relocate::Fixup};
use rustc_hash::FxHashSet;
use std::fs::File;
use std::io::Write;

fn fixture() -> (File, OutputImage) {
    let mut bytes = vec![0u8; 32];
    for (at, value) in [
        (0, 0xfeed_facfu32),
        (4, 0x0100_0007),
        (12, 6),
        (16, 6),
        (24, 0x8080),
    ] {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (cmd, size) in [
        (0x19u32, 72usize),
        (0x1b, 24),
        (2, 24),
        (0xb, 80),
        (0x8000_0022, 48),
        (0x1d, 16),
    ] {
        let start = bytes.len();
        bytes.resize(start + size, 0);
        bytes[start..start + 4].copy_from_slice(&cmd.to_le_bytes());
        bytes[start + 4..start + 8].copy_from_slice(&(size as u32).to_le_bytes());
        if cmd == 0x19 {
            bytes[start + 8..start + 14].copy_from_slice(b"__DATA");
            for (offset, value) in [(24, 0x1000u64), (32, 0x1000), (48, 4096)] {
                bytes[start + offset..start + offset + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
    let command_size = (bytes.len() - 32) as u32;
    bytes[20..24].copy_from_slice(&command_size.to_le_bytes());
    bytes.resize(4096, 0);
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&bytes).unwrap();
    let image = OutputImage::read(&file).unwrap();
    (file, image)
}

fn bind(name: &[u8], offset: u64, addend: i64) -> WeakBind {
    WeakBind {
        seg: OutputSegmentId::from_usize_unchecked(0),
        seg_off: offset,
        name: name.to_vec(),
        addend,
        auth: None,
    }
}

#[test]
fn rebuild_drops_freed_sites_preserves_definition_markers_and_never_duplicates_repaired_sites() {
    let (_file, image) = fixture();
    let old = bald_macho_dyld::encode_weak_bind(
        vec![
            bind(b"_keep", 0x20, 5),
            bind(b"_old", 0x40, 0),
            bind(b"_at_end", 0x48, 0),
            bind(b"_replace", 0x60, 0),
        ],
        &[b"_strong", b"_unused"],
    )
    .unwrap();
    let fixups = [
        (
            0x1060,
            Fixup::Bind {
                name: b"_new".to_vec(),
                addend: -7,
                ordinal: 1,
                weak: false,
                auth: None,
            },
        ),
        (
            0x1080,
            Fixup::Bind {
                name: b"_strong_import".to_vec(),
                addend: 0,
                ordinal: 2,
                weak: false,
                auth: None,
            },
        ),
    ];
    let normal = bald_macho_dyld::encode_bind(&decode_weak_binds(&old).unwrap().0).unwrap();
    let weak = FxHashSet::from_iter([b"_new".to_vec()]);
    let (bytes, needed) = restream(
        &image,
        &old,
        &normal,
        &[],
        &[(0x1040, 0x1048), (0x1060, 0x1068)],
        &fixups,
        &weak,
    )
    .unwrap();
    assert!(needed);
    let (binds, definitions) = decode_weak_binds(&bytes).unwrap();
    assert_eq!(definitions, [b"_strong".to_vec(), b"_unused".to_vec()]);
    assert_eq!(
        binds
            .iter()
            .map(|b| (b.name.as_slice(), b.seg_off, b.addend))
            .collect::<Vec<_>>(),
        [
            (b"_at_end".as_slice(), 0x48, 0),
            (b"_keep".as_slice(), 0x20, 5),
            (b"_new".as_slice(), 0x60, -7)
        ]
    );
    let (again, needed) = restream(
        &image,
        &bytes,
        &normal,
        &[],
        &[(0x1060, 0x1068)],
        &fixups,
        &weak,
    )
    .unwrap();
    assert!(needed);
    assert_eq!(again, bytes);
    let (definitions_only, needed) = restream(
        &image,
        &bytes,
        &normal,
        &[],
        &[(0x1000, 0x2000)],
        &[],
        &weak,
    )
    .unwrap();
    assert!(!needed);
    let (binds, definitions) = decode_weak_binds(&definitions_only).unwrap();
    assert!(binds.is_empty());
    assert_eq!(definitions.len(), 2);
}

#[test]
fn weak_binding_flag_updates_preserve_weak_definitions_and_namespace_flags() {
    let (file, mut image) = fixture();
    for before in [0x8080u32, 0x18080] {
        image.head[24..28].copy_from_slice(&before.to_le_bytes());
        for needed in [false, true] {
            let mut overlay = Overlay::new(&file, 4096);
            mark_header(&image, &mut overlay, needed).unwrap();
            let page = overlay.loaded_mut(0).unwrap();
            let flags = u32::from_le_bytes(page[24..28].try_into().unwrap());
            assert_eq!(flags, 0x8080 | if needed { 0x10000 } else { 0 });
        }
    }
}

#[test]
fn local_weak_sites_keep_the_existing_atom_proof_and_survive_synthetic_rebases() {
    let (_file, image) = fixture();
    let old = bald_macho_dyld::encode_weak_bind(vec![bind(b"_local", 0x20, 3)], &[]).unwrap();
    let fixups = [(
        0x1020,
        Fixup::Rebase {
            target: 0x180,
            auth: None,
        },
    )];
    let weak = FxHashSet::default();
    // A normal import with the same name at another location cannot turn this
    // image's own weak binding into an imported binding.
    let other = bald_macho_dyld::encode_weak_bind(vec![bind(b"_local", 0x60, 0)], &[]).unwrap();
    let normal = bald_macho_dyld::encode_bind(&decode_weak_binds(&other).unwrap().0).unwrap();
    let error = restream(
        &image,
        &old,
        &normal,
        &[(0x1020, 0x1028)],
        &[(0x1020, 0x1028)],
        &fixups,
        &weak,
    )
    .unwrap_err();
    assert!(error.contains("old pointer is weak-bound"), "{error}");
    // Repairing an existing local GOT slot retains its independent coalescing
    // operation; rebasing its default address does not replace that operation.
    let (retained, needed) = restream(
        &image,
        &old,
        &normal,
        &[],
        &[(0x1020, 0x1028)],
        &fixups,
        &weak,
    )
    .unwrap();
    assert!(needed);
    assert_eq!(retained, old);
}
