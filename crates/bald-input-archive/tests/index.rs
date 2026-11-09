#[cfg(test)]
mod tests {
    use bald_input_archive::index::Index;
    #[test]
    fn names_stay_with_their_indexed_member_for_both_widths() {
        for wide in [false, true] {
            let mut bytes = Vec::new();
            for value in [3u64, 100, 80, 100] {
                if wide {
                    bytes.extend(value.to_be_bytes());
                } else {
                    bytes.extend((value as u32).to_be_bytes());
                }
            }
            bytes.extend(b"second\0first\0second\0");
            let index = Index::parse(&bytes, wide).unwrap();
            assert_eq!(index.names(100), [b"second".as_slice(), b"second".as_slice()]);
            assert_eq!(index.names(80), [b"first".as_slice()]);
            assert!(index.names(10).is_empty());
            assert!(index.raw_names(100).is_none());
            bytes.pop();
            assert!(Index::parse(&bytes, wide).is_none());
        }
    }
}

#[cfg(test)]
mod runs_tests {
    use bald_input_archive::index::Index;
    #[test]
    fn ordered_runs_preserve_all_name_lengths_and_stop_at_declared_count() {
        for wide in [false, true] {
            let mut data = Vec::new();
            let offsets = [64u64; 80].into_iter().chain([128; 80]).collect::<Vec<_>>();
            for value in std::iter::once(offsets.len() as u64).chain(offsets) {
                if wide {
                    data.extend(value.to_be_bytes());
                } else {
                    data.extend((value as u32).to_be_bytes());
                }
            }
            let mut expected = Vec::new();
            for n in 0..160 {
                let mut name = vec![b'x'; n % 40];
                // Exercise bytes adjacent to the zero-byte word detector's
                // subtraction borrows as well as empty names.
                if let Some(byte) = name.last_mut() {
                    *byte = 1;
                }
                data.extend_from_slice(&name);
                data.push(0);
                expected.push(name);
            }
            let index = Index::parse(&data, wide).unwrap();
            let (raw, count) = index.raw_names(64).unwrap();
            assert_eq!(count, 80);
            assert_eq!(raw.iter().filter(|&&byte| byte == 0).count(), count);
            assert_eq!(index.raw_names(10), Some((b"".as_slice(), 0)));
            assert!(index.is_empty(10));
            assert_eq!(index.names(64), expected[..80].iter().map(Vec::as_slice).collect::<Vec<_>>());
            assert_eq!(index.names(128), expected[80..].iter().map(Vec::as_slice).collect::<Vec<_>>());
            data.pop();
            assert!(Index::parse(&data, wide).is_none());
        }
    }
}

#[test]
fn eager_names_preserve_all_alignments_high_bytes_and_truncation() {
    use bald_input_archive::index::Index;
    let names: Vec<Vec<u8>> = (0..80).map(|n| (0..n).map(|i| ((i * 73 + n) % 255 + 1) as u8).collect()).collect();
    for padding in 0..32 {
        for wide in [false, true] {
            let mut bytes = vec![0xff; padding];
            for word in std::iter::once(80u64).chain(std::iter::repeat_n(64, 80)) {
                if wide {
                    bytes.extend(word.to_be_bytes());
                } else {
                    bytes.extend((word as u32).to_be_bytes());
                }
            }
            for name in &names {
                bytes.extend(name);
                bytes.push(0);
            }
            let end = bytes.len();
            bytes.extend(b"unterminated");
            let index = Index::parse(&bytes[padding..], wide).unwrap();
            assert_eq!(index.names(64), names.iter().map(Vec::as_slice).collect::<Vec<_>>());
            assert!(Index::parse(&bytes[padding..end - 1], wide).is_none());
        }
    }
}

#[test]
fn repeated_offsets_stop_at_every_chunk_boundary_and_preserve_reappearing_members() {
    use bald_input_archive::index::Index;
    for wide in [false, true] {
        for first in [1, 2, 3, 4, 5, 7, 8, 15, 16, 17] {
            for second in [1, 2, 3, 4, 5, 7, 8, 15, 16, 17] {
                let offsets: Vec<_> =
                    std::iter::repeat_n(64u64, first).chain(std::iter::repeat_n(128, second)).chain([64]).collect();
                let mut bytes = Vec::new();
                for word in std::iter::once(offsets.len() as u64).chain(offsets.iter().copied()) {
                    if wide {
                        bytes.extend(word.to_be_bytes());
                    } else {
                        bytes.extend((word as u32).to_be_bytes());
                    }
                }
                let names: Vec<_> = (0..offsets.len()).map(|i| format!("symbol{i}").into_bytes()).collect();
                for name in &names {
                    bytes.extend(name);
                    bytes.push(0);
                }
                let index = Index::parse(&bytes, wide).unwrap();
                for offset in [64, 128] {
                    let expected: Vec<_> = offsets
                        .iter()
                        .zip(&names)
                        .filter(|(at, _)| **at == offset)
                        .map(|(_, name)| name.as_slice())
                        .collect();
                    assert_eq!(index.names(offset as usize), expected);
                }
                bytes.pop();
                assert!(Index::parse(&bytes, wide).is_none());
            }
        }
    }
}
