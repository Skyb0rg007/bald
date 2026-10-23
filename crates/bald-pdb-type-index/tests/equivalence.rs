mod reference;

use bald_codeview_types::{FIRST, Records, stream, u32_at};
use bald_pdb_type_index::records;
use rayon::ThreadPoolBuilder;

fn fixture(count: u32) -> (Vec<u8>, Vec<u8>) {
    let mut built = Records::default();
    for i in 0..count {
        let len = 12 + 4 * (i % 9) as usize;
        let mut record = vec![0; len];
        record[..2].copy_from_slice(&((len - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x1002u16.to_le_bytes());
        record[4..8].copy_from_slice(&(0x74 + i % 7).to_le_bytes());
        built.push(&record).unwrap();
    }
    stream(built, 9).unwrap()
}

fn compare(bytes: &[u8], hashes: &[u8]) {
    let expected = reference::records(bytes.to_vec(), hashes);
    let actual = records(bytes.to_vec(), hashes);
    match (expected, actual) {
        (Ok(expected), Ok(actual)) => {
            assert_eq!(actual.offsets, expected.offsets);
            assert_eq!(actual.bytes, expected.bytes);
        }
        (Err(expected), Err(actual)) => assert_eq!(actual.to_string(), expected.to_string()),
        _ => panic!("record indexing success/failure differs"),
    }
}

#[test]
fn parallel_table_matches_original_and_serial_record_walk() {
    for threads in [1, 4] {
        let pool = ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            for count in [0, 1, 2, 32, 1000, 20_000] {
                let (bytes, hashes) = fixture(count);
                compare(&bytes, &hashes);
                let actual = records(bytes.clone(), &hashes).unwrap();
                let serial = Records::from_stream(bytes).unwrap();
                assert_eq!(actual.offsets, serial.offsets);
                assert_eq!(actual.bytes, serial.bytes);
            }
        });
    }
}

#[test]
fn damaged_block_metadata_keeps_serial_fallback_and_errors() {
    let pool = ThreadPoolBuilder::new().num_threads(4).build().unwrap();
    pool.install(|| {
        let (bytes, hashes) = fixture(2000);
        for (at, values) in [
            (4, vec![0, 55, 57]),
            (8, vec![FIRST - 1, FIRST + 1]),
            (
                12,
                vec![
                    FIRST - 1,
                    FIRST,
                    FIRST + 1999,
                    FIRST + 2001,
                    FIRST + (bytes.len() / 4) as u32 + 1,
                ],
            ),
            (16, vec![0, 1, bytes.len() as u32]),
            (40, vec![0, hashes.len() as u32, u32::MAX]),
            (
                44,
                vec![
                    0,
                    1,
                    7,
                    8,
                    u32_at(&bytes, 44).unwrap() - 1,
                    u32_at(&bytes, 44).unwrap() + 1,
                ],
            ),
        ] {
            for value in values {
                let mut damaged = bytes.clone();
                damaged[at..at + 4].copy_from_slice(&value.to_le_bytes());
                compare(&damaged, &hashes);
            }
        }
        let start = u32_at(&bytes, 40).unwrap() as usize;
        for at in (start..hashes.len()).step_by(4) {
            for value in [0, 1, 7, u32::MAX] {
                let mut damaged = hashes.clone();
                damaged[at..at + 4].copy_from_slice(&value.to_le_bytes());
                compare(&bytes, &damaged);
            }
        }
        for at in [56, 57, 68, 69] {
            for value in [0, 1, 255] {
                let mut damaged = bytes.clone();
                damaged[at] = value;
                compare(&damaged, &hashes);
            }
        }
        for len in [0, 4, 55, 56, 57, bytes.len() - 1] {
            compare(&bytes[..len], &hashes);
        }
        compare(&bytes, &[]);
    });
}
