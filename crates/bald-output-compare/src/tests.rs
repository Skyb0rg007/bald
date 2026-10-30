use super::scratch::{LIMIT, update};

#[test]
fn bounded_and_canonical_calls_share_nesting_and_keep_distinct_budgets() {
    use super::scratch::{METADATA_LIMIT, materialize, update_bounded};

    let mut oversized = vec![0xa5; METADATA_LIMIT + 1];
    assert!(
        !update_bounded(&mut oversized, usize::MAX, |_| {
            panic!("a caller cannot exceed the worker's scratch budget")
        })
        .unwrap()
    );
    assert!(oversized.iter().all(|&byte| byte == 0xa5));

    let mut metadata = vec![0xa5; LIMIT + 1];
    assert!(
        update_bounded(&mut metadata, METADATA_LIMIT, |bytes| {
            bytes.fill(0x73);
            let mut nested = [0x29; 17];
            assert_eq!(
                materialize(&mut nested, |_| -> anyhow::Result<()> {
                    panic!("nested entry points must use the ordinary fallback")
                })?,
                None
            );
            assert_eq!(nested, [0x29; 17]);
            Ok(())
        })
        .unwrap()
    );
    assert!(metadata.iter().all(|&byte| byte == 0x73));
    assert_eq!(
        materialize(&mut metadata, |_| -> anyhow::Result<()> {
            panic!("canonical writes retain their smaller budget")
        })
        .unwrap(),
        None
    );
    assert!(metadata.iter().all(|&byte| byte == 0x73));
}

#[test]
fn bounded_buffers_handle_varying_sizes_and_nested_fallback() {
    for len in [LIMIT, 1, 4097, 255, LIMIT / 2, 0, LIMIT + 1] {
        let expected: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut output = vec![0xff; len];
        let mut invoked = false;
        let handled = update(&mut output, |buffer| {
            invoked = true;
            buffer.copy_from_slice(&expected);
            let mut nested = [7; 17];
            assert!(
                !update(&mut nested, |_| panic!(
                    "nested materializer must fall back"
                ))
                .unwrap()
            );
            assert_eq!(nested, [7; 17]);
            Ok(())
        })
        .unwrap();
        assert_eq!(handled, len <= LIMIT);
        assert_eq!(invoked, handled);
        if handled {
            assert_eq!(output, expected);
        } else {
            assert!(output.iter().all(|&b| b == 0xff));
        }
    }
}
#[cfg(unix)]
#[test]
fn exact_unchanged_bytes_do_not_dirty_the_mapping() {
    use std::io::Write;
    let mut file = tempfile::tempfile().unwrap();
    let mut expected = vec![0x53; 8193];
    file.write_all(&expected).unwrap();
    // SAFETY: the exclusively owned file is retained and not resized during mapping.
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    file.set_times(std::fs::FileTimes::new().set_modified(old))
        .unwrap();
    assert!(
        update(&mut map, |bytes| {
            bytes.copy_from_slice(&expected);
            Ok(())
        })
        .unwrap()
    );
    assert_eq!(file.metadata().unwrap().modified().unwrap(), old);
    expected[4096] = 9;
    expected[8192] = 17;
    assert!(
        update(&mut map, |bytes| {
            bytes.copy_from_slice(&expected);
            Ok(())
        })
        .unwrap()
    );
    assert_eq!(&map[..], expected);
    // Some virtualized filesystems do not update mtime after a read fault
    // has populated a writable PTE. Establish that observation independently;
    // unchanged-output mtime and changed bytes above are always checked.
    let mut control = tempfile::tempfile().unwrap();
    control.write_all(&[0; 4096]).unwrap();
    // SAFETY: this control file is exclusively owned and never resized.
    let mut probe = unsafe { memmap2::MmapMut::map_mut(&control).unwrap() };
    control
        .set_times(std::fs::FileTimes::new().set_modified(old))
        .unwrap();
    std::hint::black_box(probe[0]);
    probe[0] = 1;
    if control.metadata().unwrap().modified().unwrap() != old {
        assert_ne!(file.metadata().unwrap().modified().unwrap(), old);
    } else {
        eprintln!("skipping: changed-mmap mtime control unsupported after a read fault");
    }
}

#[test]
fn metadata_budget_keeps_full_canonical_render_and_transactional_errors() {
    use super::scratch::{METADATA_LIMIT, update_bounded};
    for len in [LIMIT + 1, METADATA_LIMIT, METADATA_LIMIT + 1] {
        let mut output = vec![0xa5; len];
        let before = output.clone();
        let handled = update_bounded(&mut output, METADATA_LIMIT, |bytes| {
            bytes.fill(0);
            bytes[len - 1] = 0x37;
            Ok(())
        })
        .unwrap();
        assert_eq!(handled, len <= METADATA_LIMIT);
        if !handled {
            assert_eq!(output, before);
            continue;
        }
        assert!(output[..len - 1].iter().all(|b| *b == 0));
        assert_eq!(output[len - 1], 0x37);
        let before = output.clone();
        assert!(
            update_bounded(&mut output, METADATA_LIMIT, |bytes| {
                bytes.fill(0x19);
                anyhow::bail!("canonical relocation rejected")
            })
            .is_err()
        );
        assert_eq!(output, before);
        assert!(!update(&mut output, |_| panic!("ordinary bound grew")).unwrap());
    }
    let mut output = vec![0x71; METADATA_LIMIT + 1];
    assert!(!update_bounded(&mut output, usize::MAX, |_| panic!("hard cap grew")).unwrap());
}
