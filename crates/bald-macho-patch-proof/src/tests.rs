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
        overlay
            .write(3 * page, &original[3 * page..4 * page])
            .unwrap();
        overlay
            .write_input(4 * page, &original[4 * page..5 * page])
            .unwrap();
        let crate::image::Signed { writes, uuid, .. } = overlay.sign(&image).unwrap();
        let slots: Vec<_> = writes
            .iter()
            .filter(|(at, _)| *at >= limit)
            .map(|(at, bytes)| (*at, bytes.len()))
            .collect();
        assert_eq!(slots, [(limit, 3 * 32), (limit + 7 * 32, 32)]);
        assert_eq!(
            writes
                .iter()
                .any(|(at, bytes)| *at == 2 * page && matches!(bytes, Cow::Borrowed(_))),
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
            assert_eq!(
                &actual[limit + index * 32..limit + (index + 1) * 32],
                &bald_sha256::sha256(bytes)
            );
        }
        source.rewind().unwrap();
        let mut retained = Vec::new();
        source.read_to_end(&mut retained).unwrap();
        assert!(retained == original);
    }
}
