//! Checked layout cursor and write ranges for serialized cache records.
pub struct CacheLayout(usize);

impl CacheLayout {
    pub fn new(offset: usize) -> Self {
        Self(offset)
    }

    pub fn position(&self) -> usize {
        self.0
    }

    pub fn take(&mut self, len: usize) -> std::io::Result<usize> {
        let start = self.0;
        self.0 = start
            .checked_add(len)
            .ok_or_else(|| std::io::Error::other("cache layout size overflow"))?;
        Ok(start)
    }

    pub fn align(&mut self, alignment: usize) -> std::io::Result<()> {
        debug_assert!(alignment.is_power_of_two());
        let mask = alignment - 1;
        self.0 = self
            .0
            .checked_add(mask)
            .ok_or_else(|| std::io::Error::other("cache layout alignment overflow"))?
            & !mask;
        Ok(())
    }
}

pub fn cache_range_mut(data: &mut [u8], offset: usize, len: usize) -> std::io::Result<&mut [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| std::io::Error::other("cache write range overflow"))?;
    data.get_mut(offset..end)
        .ok_or_else(|| std::io::Error::other("cache write range exceeds planned buffer"))
}

#[cfg(test)]
mod tests {
    use super::{CacheLayout, cache_range_mut};
    #[test]
    fn cache_layout_rejects_overflow_and_out_of_plan_writes() {
        let mut layout = CacheLayout::new(usize::MAX);
        assert!(layout.take(1).is_err());

        let mut layout = CacheLayout::new(usize::MAX - 3);
        assert!(layout.align(8).is_err());

        let mut bytes = [0u8; 4];
        assert!(cache_range_mut(&mut bytes, 3, 2).is_err());
    }
}
