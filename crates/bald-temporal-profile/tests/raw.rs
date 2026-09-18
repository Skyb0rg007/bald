use bald_temporal_profile::read;

fn put(bytes: &mut [u8], at: usize, width: usize, n: u64, big: bool) {
    let value = if big {
        n.to_be_bytes()
    } else {
        n.to_le_bytes()
    };
    bytes[at..at + width].copy_from_slice(if big {
        &value[8 - width..]
    } else {
        &value[..width]
    });
}

// Explicit wire layouts from LLVM's InstrProfData.inc. These fixtures also
// exercise targets which the native instrumentation runtime cannot execute.
fn fixture(version: u64, pointer: usize, big: bool, coverage: bool) -> Vec<u8> {
    let (header, stride, count_offset, names_offset, delta_offset, kinds) = match (version, pointer)
    {
        (8, 8) => (88, 48, 40, 56, 64, 2),
        (8, 4) => (88, 40, 28, 56, 64, 2),
        (9, 8) => (112, 64, 48, 72, 80, 2),
        (9, 4) => (112, 48, 32, 72, 80, 2),
        (10, 8) => (128, 64, 48, 72, 80, 3),
        (10, 4) => (128, 48, 32, 72, 80, 3),
        _ => unreachable!(),
    };
    let mut b = vec![0; header + 2 * stride + 16 + 16];
    let magic = if pointer == 8 {
        0xff6c70726f667281
    } else {
        0xff6c70726f665281
    };
    put(&mut b, 0, 8, magic, big);
    put(
        &mut b,
        8,
        8,
        version | (1 << 63) | if coverage { 1 << 60 } else { 0 },
        big,
    );
    put(&mut b, 24, 8, 2, big);
    put(&mut b, 40, 8, if coverage { 16 } else { 2 }, big);
    put(&mut b, names_offset, 8, 9, big);
    // Negative counter delta exercises pointer-width wrapping arithmetic.
    let delta = if pointer == 8 {
        u64::MAX - 1023
    } else {
        u64::from(u32::MAX) - 1023
    };
    put(&mut b, delta_offset, 8, delta, big);
    put(&mut b, header - 8, 8, kinds - 1, big);
    for (i, hash) in [0x5cf8c24cdb18bdac, 0xe413754a191db537]
        .into_iter()
        .enumerate()
    {
        let offset = header + i * stride;
        put(&mut b, offset, 8, hash, big);
        put(
            &mut b,
            offset + 16,
            pointer,
            delta
                .wrapping_sub((i * stride) as u64)
                .wrapping_add((i * 8) as u64),
            big,
        );
        put(
            &mut b,
            offset + count_offset,
            4,
            if coverage { 8 } else { 1 },
            big,
        );
    }
    put(&mut b, header + 2 * stride, 8, 2, big); // foo was called second
    put(&mut b, header + 2 * stride + 8, 8, 1, big);
    b[header + 2 * stride + 16..header + 2 * stride + 25].copy_from_slice(b"\x07\x00foo\x01bar");
    b
}

#[test]
fn raw_wire_versions_pointer_widths_endianness_and_byte_coverage() {
    for version in 8..=10 {
        for pointer in [4, 8] {
            for big in [false, true] {
                for coverage in [false, true] {
                    let b = fixture(version, pointer, big, coverage);
                    assert_eq!(
                        read(&b).unwrap(),
                        vec![vec![b"bar".to_vec(), b"foo".to_vec()]],
                        "version={version} pointer={pointer} big={big} coverage={coverage}"
                    );
                    for end in 0..b.len() {
                        assert!(
                            read(&b[..end]).is_err(),
                            "accepted truncated profile ending at {end}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn concatenated_modules_form_one_timestamp_ordered_trace() {
    let mut first = fixture(10, 8, false, false);
    let mut second = first.clone();
    put(&mut second, 256, 8, 3, false); // foo
    put(&mut second, 264, 8, 0, false); // bar not called
    first.extend_from_slice(&second);
    assert_eq!(
        read(&first).unwrap(),
        vec![vec![b"bar".to_vec(), b"foo".to_vec(), b"foo".to_vec()]]
    );
    let mut unset = fixture(9, 8, false, false);
    put(&mut unset, 240, 8, 0, false);
    put(&mut unset, 248, 8, u64::MAX, false);
    assert!(read(&unset).unwrap().is_empty());
}

#[test]
fn corrupted_raw_metadata_fails_without_panics() {
    let valid = fixture(10, 8, false, false);
    for offset in [16, 24, 32, 40, 48, 56, 64, 72, 80, 104, 112, 120, 144] {
        let mut b = valid.clone();
        put(&mut b, offset, 8, u64::MAX, false);
        assert!(read(&b).is_err(), "accepted bad field at {offset}");
    }
    for at in 0..valid.len() {
        for value in [0, 0x7f, 0x80, 0xff] {
            let mut b = valid.clone();
            b[at] = value;
            let _ = read(&b); // Every mutation must return normally, including valid ones.
        }
    }
}

#[test]
fn incomplete_profiles_require_correlation_instead_of_losing_traces() {
    for version in 8..=10 {
        for pointer in [4, 8] {
            for big in [false, true] {
                let header = match version {
                    8 => 88,
                    9 => 112,
                    _ => 128,
                };
                let names_offset = if version == 8 { 56 } else { 72 };
                let delta_offset = if version == 8 { 64 } else { 80 };
                let mut empty = fixture(version, pointer, big, false)[..header].to_vec();
                for offset in [24, 40, names_offset, delta_offset] {
                    put(&mut empty, offset, 8, 0, big);
                }
                assert!(read(&empty).unwrap().is_empty());
                for debug in [false, true] {
                    let mut incomplete = empty.clone();
                    put(
                        &mut incomplete,
                        8,
                        8,
                        version | (1 << 63) | if debug { 1 << 59 } else { 0 },
                        big,
                    );
                    put(&mut incomplete, 40, 8, 1, big);
                    let mut timestamp = [0u8; 8];
                    put(&mut timestamp, 0, 8, 1, big);
                    incomplete.extend_from_slice(&timestamp);
                    for after_valid in [false, true] {
                        let mut input = if after_valid {
                            fixture(version, pointer, big, false)
                        } else {
                            Vec::new()
                        };
                        input.extend_from_slice(&incomplete);
                        let error = read(&input).unwrap_err().to_string();
                        assert!(
                            error.contains("llvm-profdata merge --binary-file="),
                            "{error}"
                        );
                        assert!(error.contains("--debug-info="), "{error}");
                        assert!(error.contains("--irpgo-profile"), "{error}");
                    }
                }
            }
        }
    }
}
