use super::scratch::{LIMIT, update};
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
    assert_ne!(file.metadata().unwrap().modified().unwrap(), old);
}
