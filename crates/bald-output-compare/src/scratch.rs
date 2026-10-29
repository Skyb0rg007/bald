use anyhow::Result;
use std::cell::RefCell;
pub(super) const LIMIT: usize = 256 << 10;
pub(super) const METADATA_LIMIT: usize = 1 << 20;
thread_local! {static SCRATCH: RefCell<Vec<u8>>=const {RefCell::new(Vec::new())};}

/// The callback materializes the complete contribution. Returning false means
/// no bytes were touched and the ordinary writer must handle the contribution.
pub(super) fn update(
    destination: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<bool> {
    update_bounded(destination, LIMIT, write)
}

/// A caller-selected cache budget, always capped at one MiB per worker.
/// Oversized contributions and nested callbacks retain ordinary fallback.
pub(super) fn update_bounded(
    destination: &mut [u8],
    limit: usize,
    write: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<bool> {
    if destination.len() > limit.min(METADATA_LIMIT) {
        return Ok(false);
    }
    SCRATCH.with(|slot| {
        let Ok(mut storage) = slot.try_borrow_mut() else {
            return Ok(false);
        };
        // Retain the maximum initialized length instead of shrinking and
        // repeatedly zeroing growth between differently sized contributions.
        if storage.len() < destination.len() {
            storage.resize(destination.len(), 0);
        }
        let bytes = &mut storage[..destination.len()];
        write(bytes)?;
        if destination != bytes {
            for (old, new) in destination.chunks_mut(4096).zip(bytes.chunks(4096)) {
                if old != new {
                    old.copy_from_slice(new);
                }
            }
        }
        Ok(true)
    })
}

/// Render a complete bounded run, including every gap, from canonical inputs.
/// The callback must materialize every byte and still performs all validation.
/// `None` leaves the destination untouched and asks the caller to write directly.
pub fn materialize<T>(
    destination: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<T>,
) -> Result<Option<T>> {
    if destination.len() > LIMIT {
        return Ok(None);
    }
    SCRATCH.with(|slot| {
        let Ok(mut storage) = slot.try_borrow_mut() else {
            return Ok(None);
        };
        if storage.len() < destination.len() {
            storage.resize(destination.len(), 0);
        }
        let bytes = &mut storage[..destination.len()];
        let result = write(bytes)?;
        if destination != bytes {
            for (old, new) in destination.chunks_mut(4096).zip(bytes.chunks(4096)) {
                if old != new {
                    old.copy_from_slice(new);
                }
            }
        }
        Ok(Some(result))
    })
}

#[cfg(test)]
mod materialize_tests {
    #[test]
    fn canonical_bytes_do_not_depend_on_destination_or_prior_scratch() {
        for len in [0, 1, 4095, 4096, 4097, super::LIMIT] {
            let mut destination = vec![0xa5; len];
            // Poison the retained initialized scratch before canonical render.
            let mut poison = vec![0x11; super::LIMIT];
            super::materialize(&mut poison, |bytes| {
                bytes.fill(0x7b);
                Ok(())
            })
            .unwrap();
            let result = super::materialize(&mut destination, |bytes| {
                bytes.fill(0);
                if let Some(last) = bytes.last_mut() {
                    *last = 0x73;
                }
                Ok(17)
            })
            .unwrap();
            assert_eq!(result, Some(17));
            if len > 0 {
                assert!(destination[..len - 1].iter().all(|v| *v == 0));
                assert_eq!(destination[len - 1], 0x73);
            }
            let before = destination.clone();
            assert!(
                super::materialize::<()>(&mut destination, |bytes| {
                    bytes.fill(0);
                    anyhow::bail!("record rejected")
                })
                .is_err()
            );
            assert_eq!(destination, before);
        }
    }
    #[test]
    fn bounded_and_nested_fallbacks_do_not_execute_callbacks() {
        let mut large = vec![0xa5; super::LIMIT + 1];
        assert_eq!(
            super::materialize(&mut large, |_| -> anyhow::Result<()> {
                panic!("large fallback must not render")
            })
            .unwrap(),
            None
        );
        assert!(large.iter().all(|v| *v == 0xa5));
        let mut outer = [7; 32];
        super::materialize(&mut outer, |_| {
            let mut inner = [9; 32];
            assert_eq!(
                super::materialize(&mut inner, |_| -> anyhow::Result<()> {
                    panic!("nested fallback must not render")
                })?,
                None
            );
            assert_eq!(inner, [9; 32]);
            Ok(())
        })
        .unwrap();
    }
}

#[inline]
pub fn clear_gap(bytes: &mut [u8]) {
    if bytes.iter().any(|&byte| byte != 0) {
        bytes.fill(0);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod gap_tests {
    #[test]
    fn zero_holes_remain_clean_and_corrupted_holes_are_repaired() {
        use std::io::Write;
        use std::time::{Duration, UNIX_EPOCH};
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[0; 8193]).unwrap();
        file.sync_all().unwrap();
        // SAFETY: the exclusively owned backing file stays mapped and is never resized.
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        file.set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        super::clear_gap(&mut map);
        assert_eq!(file.metadata().unwrap().modified().unwrap(), old);
        map[4095..4098].fill(0xa5);
        super::clear_gap(&mut map[4096..4098]);
        assert_eq!(&map[4095..4099], &[0xa5, 0, 0, 0]);
    }
}
