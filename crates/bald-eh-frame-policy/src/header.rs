//! Cheap monotone input ranges; only suspect links need a final-address scan.
#[derive(Default)]
pub struct Probe {
    previous: Option<(u32, u64)>,
}
impl Probe {
    #[inline]
    pub fn suspect(&mut self, section: u32, start: u64, range: Option<u64>) -> bool {
        let Some(end) = range
            .filter(|&size| size != 0)
            .and_then(|size| start.checked_add(size))
        else {
            return true;
        };
        let suspect = self.previous.is_some_and(|(previous, end)| {
            section < previous || section == previous && start < end
        });
        self.previous = Some((section, end));
        suspect
    }
}
pub fn width(encoding: u8, word: usize) -> Option<usize> {
    Some(match encoding & 15 {
        0 | 8 => word,
        2 | 10 => 2,
        3 | 11 => 4,
        4 | 12 => 8,
        _ => return None,
    })
}
/// PC range uses only the format bits of the initial-location encoding.
pub fn range(bytes: &[u8], encoding: u8, word: usize, big: bool) -> Option<u64> {
    let width = width(encoding, word)?;
    let value = bytes.get(8 + width..8 + 2 * width)?;
    let mut raw = [0u8; 8];
    if big {
        raw[8 - width..].copy_from_slice(value);
        Some(u64::from_be_bytes(raw))
    } else {
        raw[..width].copy_from_slice(value);
        Some(u64::from_le_bytes(raw))
    }
}

/// A discoverable EH pointer without a binary-search count/table, as BFD emits
/// when it cannot associate a PC relocation with an input section.
#[cold]
pub fn write_omitted(
    image: &mut [u8],
    section: &bald_layout_merge_types::OutputSection,
    eh: u64,
    wide: bool,
    big: bool,
) -> anyhow::Result<()> {
    let width = if wide { 8 } else { 4 };
    let at = usize::try_from(section.offset.get()).map_err(|error| {
        bald_error::implementation::integer_context(error, ".eh_frame_hdr offset exceeds usize")
    })?;
    let bytes = image
        .get_mut(at..at + 4 + width)
        .ok_or_else(|| bald_error::implementation::missing(".eh_frame_hdr exceeds output"))?;
    bytes[..4].copy_from_slice(&[1, if wide { 0x1c } else { 0x1b }, 0xff, 0xff]);
    let value = eh.wrapping_sub(section.addr + 4);
    if wide {
        bytes[4..].copy_from_slice(&if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    } else {
        let value = i32::try_from(value as i64).map_err(|error| {
            bald_error::implementation::integer_context(
                error,
                ".eh_frame_hdr EH pointer is out of range",
            )
        })?;
        bytes[4..].copy_from_slice(&if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Probe, range};
    #[test]
    fn monotone_ranges_skip_cold_planning_but_aliases_overlap_and_empty_do_not() {
        let mut probe = Probe::default();
        assert!(!probe.suspect(1, 0, Some(8)));
        assert!(!probe.suspect(1, 8, Some(8)));
        assert!(!probe.suspect(2, 0, Some(1)));
        assert!(probe.suspect(1, 0, Some(8)));
        assert!(Probe::default().suspect(1, 0, Some(0)));
        assert!(Probe::default().suspect(1, u64::MAX, Some(1)));
    }
    #[test]
    fn range_decoding_uses_word_format_and_byte_order() {
        for (encoding, word, width) in [
            (0, 4, 4),
            (0, 8, 8),
            (0x1b, 8, 4),
            (0x1c, 4, 8),
            (0x0a, 8, 2),
        ] {
            for big in [false, true] {
                let mut bytes = vec![0; 8 + 2 * width];
                let raw = if big {
                    257u64.to_be_bytes()
                } else {
                    257u64.to_le_bytes()
                };
                bytes[8 + width..].copy_from_slice(if big {
                    &raw[8 - width..]
                } else {
                    &raw[..width]
                });
                assert_eq!(range(&bytes, encoding, word, big), Some(257));
            }
        }
    }
}
