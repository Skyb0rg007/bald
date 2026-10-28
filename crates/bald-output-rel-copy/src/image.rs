//! Sparse writes into an output owned by the current transaction.
use anyhow::Result;
use memmap2::MmapMut;
use std::ops::{Deref, DerefMut, Range};

pub struct Image {
    map: MmapMut,
    pub sparse: bool,
    retained: usize,
    written: usize,
    cleared: usize,
}
impl Image {
    pub fn new(map: MmapMut, sparse: bool) -> Self {
        Self {
            map,
            sparse,
            retained: 0,
            written: 0,
            cleared: 0,
        }
    }
    /// Source contributions are compared as units; encoded tables use small
    /// records so a single changed symbol does not dirty the whole table.
    #[inline]
    pub fn copy(&mut self, range: Range<usize>, source: &[u8], table: bool) {
        if !self.sparse {
            self.map[range].copy_from_slice(source);
            return;
        }
        if !table {
            if self.map[range.clone()] == *source {
                self.retained += source.len();
            } else {
                self.map[range].copy_from_slice(source);
                self.written += source.len();
            }
            return;
        }
        let width = 64;
        for (old, new) in self.map[range].chunks_mut(width).zip(source.chunks(width)) {
            if old == new {
                self.retained += new.len();
            } else {
                old.copy_from_slice(new);
                self.written += new.len();
            }
        }
    }
    fn zero(&mut self, range: Range<usize>) {
        let bytes = &mut self.map[range];
        if bytes.iter().any(|&byte| byte != 0) {
            bytes.fill(0);
            self.cleared += bytes.len();
        }
    }
    /// Clear only the complement of this generation's defined spans. All
    /// ranges are validated before mutation; overlaps are merged by the scan.
    pub fn gaps(&mut self, bounds: Range<usize>, mut spans: Vec<Range<usize>>) -> Result<()> {
        if !self.sparse {
            return Ok(());
        }
        spans.sort_unstable_by_key(|span| (span.start, span.end));
        self.gaps_sorted(bounds, spans.iter().cloned())
    }
    pub fn gaps_sorted(
        &mut self,
        bounds: Range<usize>,
        spans: impl Iterator<Item = Range<usize>> + Clone,
    ) -> Result<()> {
        if !self.sparse {
            return Ok(());
        }
        self.map.get(bounds.clone()).ok_or_else(|| {
            bald_error::implementation::missing("partial output gap bounds exceed image")
        })?;
        let mut previous = bounds.start;
        for span in spans.clone() {
            if span.start < previous || span.end < span.start || span.end > bounds.end {
                return Err(bald_error::implementation::literal(
                    "partial output occupied span exceeds its bounds or is unsorted",
                ));
            }
            previous = span.start;
        }
        let mut at = bounds.start;
        for span in spans {
            if span.start > at {
                self.zero(at..span.start);
            }
            at = at.max(span.end);
        }
        if at < bounds.end {
            self.zero(at..bounds.end);
        }
        Ok(())
    }
    pub fn report(&self) {
        if self.sparse {
            eprintln!(
                "bald: incremental ELF partial copies: retained {} bytes, wrote {} bytes, cleared {} bytes",
                self.retained, self.written, self.cleared
            );
        }
    }
}
impl Deref for Image {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.map
    }
}
impl DerefMut for Image {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.map
    }
}

#[cfg(test)]
mod tests {
    use super::Image;
    use memmap2::MmapMut;

    #[test]
    fn sparse_tables_only_write_changed_records() {
        let mut map = MmapMut::map_anon(256).unwrap();
        map.fill(0x55);
        let mut image = Image::new(map, true);
        let mut source = [0x55; 192];
        source[80] = 0x77;
        image.copy(32..224, &source, true);
        assert_eq!(image[112], 0x77);
        assert_eq!(image.retained, 128);
        assert_eq!(image.written, 64);
        assert!(image[..32].iter().all(|&byte| byte == 0x55));
        assert!(image[224..].iter().all(|&byte| byte == 0x55));
    }

    #[test]
    fn gaps_merge_overlaps_and_clear_removed_contents() {
        let mut map = MmapMut::map_anon(32).unwrap();
        map.fill(0xaa);
        let mut image = Image::new(map, true);
        image.gaps(4..28, vec![16..20, 8..12, 10..18]).unwrap();
        assert_eq!(&image[..4], &[0xaa; 4]);
        assert_eq!(&image[4..8], &[0; 4]);
        assert_eq!(&image[8..20], &[0xaa; 12]);
        assert_eq!(&image[20..28], &[0; 8]);
        assert_eq!(&image[28..], &[0xaa; 4]);
        assert_eq!(image.cleared, 12);
        let previous = image.to_vec();
        assert!(image.gaps(0..32, vec![0..8, 4..33]).is_err());
        assert_eq!(&*image, previous);
    }
}
