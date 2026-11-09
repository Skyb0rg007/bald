use crate::image::{OutputImage, Pages};
use std::borrow::Cow;
use std::io::{Read, Seek as _, Write as _};

#[test]
fn borrowed_input_pages_accept_overlapping_repairs_and_keep_valid_signatures() {
    for borrow_inputs in [false, true] {
        let page = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;
        let limit: usize = 1 << 20;
        let mut original = vec![1; limit];
        original[64..80].fill(9);
        let mut hashes = Vec::new();
        for bytes in original.chunks(page) {
            hashes.extend_from_slice(&bald_sha256::sha256(bytes));
        }
        original.extend_from_slice(&hashes);
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&original).unwrap();
        let image = OutputImage {
            uuid_field: 64,
            uuid: [9; 16],
            symtab: (0, 0, 0, 0),
            code_limit: limit,
            slots_at: limit,
            slots: limit / page,
        };
        let input = vec![2; 2 * page];
        let mut overlay = Pages::new(&source, &image, borrow_inputs);
        overlay.write_input(page, &input).unwrap();
        // A later relocation/debug repair must copy only the page it mutates.
        overlay.write(page + 7, &[3; 13]).unwrap();
        overlay.write_input(page + 11, &[4; 9]).unwrap();
        overlay.write(7 * page + 3, &[5; 7]).unwrap();
        // Restoring an initially borrowed page must remove it from the
        // writes and signature slots; an unchanged input page stays absent.
        overlay.write_input(3 * page, &input[..page]).unwrap();
        overlay.write(3 * page, &original[3 * page..4 * page]).unwrap();
        overlay.write_input(4 * page, &original[4 * page..5 * page]).unwrap();
        let mut cached = Vec::new();
        let crate::image::Signed { writes, uuid, unsigned_hashes, .. } =
            overlay.sign(&image, None, &mut cached).unwrap();
        assert!(unsigned_hashes.is_none() && cached.is_empty());
        let slots: Vec<_> =
            writes.iter().filter(|(at, _)| *at >= limit).map(|(at, bytes)| (*at, bytes.len())).collect();
        assert_eq!(slots, [(limit, 3 * 32), (limit + 7 * 32, 32)]);
        assert_eq!(
            writes.iter().any(|(at, bytes)| *at == 2 * page && matches!(bytes, Cow::Borrowed(_))),
            borrow_inputs,
        );
        let mut expected = original.clone();
        expected[page..3 * page].copy_from_slice(&input);
        expected[page + 7..page + 20].fill(3);
        expected[page + 11..page + 20].fill(4);
        expected[64..80].copy_from_slice(&uuid);
        expected[7 * page + 3..7 * page + 10].fill(5);
        let mut actual = original.clone();
        for (at, bytes) in writes {
            actual[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        assert!(actual[..limit] == expected[..limit]);
        for (index, bytes) in actual[..limit].chunks(page).enumerate() {
            assert_eq!(&actual[limit + index * 32..limit + (index + 1) * 32], &bald_sha256::sha256(bytes));
        }
        source.rewind().unwrap();
        let mut retained = Vec::new();
        source.read_to_end(&mut retained).unwrap();
        assert!(retained == original);
    }
}

#[test]
fn private_body_writes_overlap_hashing_and_leave_only_uuid_and_signature_repairs() {
    for (accepted, reserve) in [(false, false), (true, false), (true, true)] {
        let page = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;
        let limit = 4 << 20;
        let mut original = vec![1; limit];
        original[64..80].fill(9);
        if reserve {
            original[limit / 2..].fill(0);
        }
        let slots = bald_macho_sign::page_hashes(&original);
        original.extend_from_slice(slots.as_flattened());
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(&original).unwrap();
        let image = OutputImage {
            uuid_field: 64,
            uuid: [9; 16],
            symtab: (0, 0, 0, 0),
            code_limit: limit,
            slots_at: limit,
            slots: limit / page,
        };
        let input = vec![2; 2 << 20];
        let mut overlay = Pages::new(&source, &image, true);
        overlay.write_input(page, &input).unwrap();
        overlay.write(2 * page + 7, &[3; 13]).unwrap();
        let private = std::sync::Mutex::new(original.clone());
        let early = |_: &std::fs::File, writes: &[(usize, &[u8])]| {
            if !accepted {
                return false;
            }
            assert!(!reserve, "large untouched zero reserves keep the existing writer");
            let mut bytes = private.lock().unwrap();
            assert!(writes.iter().map(|(_, b)| b.len()).sum::<usize>() >= 2 << 20);
            for &(at, data) in writes {
                assert!(at >= page && at + data.len() <= limit);
                bytes[at..at + data.len()].copy_from_slice(data);
            }
            true
        };
        let mut cached = Vec::new();
        let signed = overlay.sign(&image, Some(&early), &mut cached).unwrap();
        assert!(signed.unsigned_hashes.is_none() && cached.is_empty());
        assert_eq!(signed.prewritten, (accepted && !reserve).then_some((0, page)));
        let mut actual = private.into_inner().unwrap();
        for (at, bytes) in signed.writes {
            if signed.prewritten.is_none_or(|(start, end)| at >= limit || (at < end && at + bytes.len() > start)) {
                actual[at..at + bytes.len()].copy_from_slice(&bytes);
            }
        }
        let mut expected = original.clone();
        expected[page..page + input.len()].copy_from_slice(&input);
        expected[2 * page + 7..2 * page + 20].fill(3);
        expected[64..80].copy_from_slice(&signed.uuid);
        assert_eq!(actual[..limit], expected[..limit]);
        for (i, bytes) in actual[..limit].chunks(page).enumerate() {
            assert_eq!(&actual[limit + i * 32..limit + (i + 1) * 32], &bald_sha256::sha256(bytes));
        }
        source.rewind().unwrap();
        let mut retained = Vec::new();
        source.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, original);
    }
}

#[test]
fn unsigned_page_hashes_survive_successive_plain_patches() {
    let page = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;
    let mut bytes = vec![1; 4 * page];
    bytes[64..80].fill(9);
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&bytes).unwrap();
    let mut image = OutputImage {
        uuid_field: 64,
        uuid: [9; 16],
        symtab: (0, 0, 0, 0),
        code_limit: bytes.len(),
        slots_at: 0,
        slots: bytes.len() / page,
    };
    assert!(Pages::new(&source, &image, true).sign(&image, None, &mut Vec::new()).is_none());
    let mut cached = bald_macho_sign::page_hashes(&bytes);
    for (at, replacement) in [(page + 17, vec![2; 19]), (2 * page + 11, vec![3; 13])] {
        let mut overlay = Pages::new(&source, &image, true);
        overlay.write_input(at, &replacement).unwrap();
        let signed = overlay.sign(&image, None, &mut cached).unwrap();
        assert!(cached.is_empty(), "the old snapshot's hashes are consumed");
        assert!(signed.writes.iter().all(|(at, data)| at + data.len() <= image.code_limit));
        bytes[at..at + replacement.len()].copy_from_slice(&replacement);
        bytes[64..80].fill(0);
        let expected_uuid = bald_macho_finish_emit::uuid_from_page_hashes(&bald_macho_sign::page_hashes(&bytes));
        assert_eq!(signed.uuid, expected_uuid);
        bytes[64..80].copy_from_slice(&expected_uuid);
        let mut published = vec![0; image.code_limit];
        source.rewind().unwrap();
        source.read_exact(&mut published).unwrap();
        for (at, data) in signed.writes {
            published[at..at + data.len()].copy_from_slice(&data);
        }
        assert_eq!(published, bytes);
        cached = signed.unsigned_hashes.expect("unsigned hashes must reach the next snapshot");
        assert_eq!(cached, bald_macho_sign::page_hashes(&published));
        source.rewind().unwrap();
        source.write_all(&published).unwrap();
        image.uuid = expected_uuid;
    }
}
