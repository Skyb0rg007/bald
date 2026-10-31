use super::{Image, PAGE};

fn sum(bytes: &[u8], offset: usize) -> i128 {
    let (head, bytes) = if offset & 1 != 0 && !bytes.is_empty() {
        (i128::from(bytes[0]) << 8, &bytes[1..])
    } else {
        (0, bytes)
    };
    let (wide, tail) = bytes.as_chunks::<8>();
    let wide_sum: i128 = wide
        .iter()
        .map(|word| i128::from(u64::from_le_bytes(*word)))
        .sum();
    let (words, tail) = tail.as_chunks::<2>();
    head + wide_sum
        + words
            .iter()
            .map(|word| i128::from(u16::from_le_bytes(*word)))
            .sum::<i128>()
        + tail.first().map_or(0, |byte| i128::from(*byte))
}

impl Image<'_> {
    /// Adjust an existing PE checksum using only changed pages and removed
    /// bytes. A null patch does no image scan. Zero-checksum legacy images are
    /// left to the driver's full-link admission rule.
    pub fn refresh_pe_checksum(&mut self) -> Result<Option<(usize, Vec<u8>)>, String> {
        if self.pages.is_empty() && self.len == self.base.len() {
            return Ok(None);
        }
        if self.base.get(..2) != Some(b"MZ") {
            return Ok(None);
        }
        let Some(offset) = self.base.get(60..64) else {
            return Ok(None);
        };
        let pe = u32::from_le_bytes(offset.try_into().unwrap()) as usize;
        if self.base.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
            return Ok(None);
        }
        let at = pe.checked_add(88).ok_or("PE checksum offset overflow")?;
        let Some(old) = self.base.get(at..at.saturating_add(4)) else {
            return Ok(None);
        };
        let stored = u32::from_le_bytes(old.try_into().unwrap());
        if stored == 0 {
            return Ok(None);
        }
        let old_sum = stored.wrapping_sub(self.base.len() as u32);
        if old_sum > 65535 {
            return Err("invalid cached PE checksum".to_owned());
        }
        let mut total = i128::from(old_sum);
        for (&index, page) in &self.pages {
            let start = index * PAGE;
            if start >= self.len {
                continue;
            }
            let end = (start + PAGE).min(self.len);
            if start < self.base.len() {
                total -= sum(&self.base[start..end.min(self.base.len())], start);
            }
            total += sum(&page[..end - start], start);
        }
        if self.len < self.base.len() {
            total -= sum(&self.base[self.len..], self.len);
        }
        // The stored field never contributes to the checksum, even when a
        // patch rewrites the page containing the optional header.
        total += sum(old, at) - sum(&self.read(at, 4).ok_or("truncated PE checksum")?, at);
        let folded = total.rem_euclid(65535) as u32;
        let folded = if folded == 0 { 65535 } else { folded };
        let bytes = folded.wrapping_add(self.len as u32).to_le_bytes();
        if self.read(at, 4).as_deref() == Some(bytes.as_slice()) {
            return Ok(None);
        }
        self.write(at, &bytes)?;
        Ok(Some((at, bytes.to_vec())))
    }
}

#[cfg(test)]
mod tests {
    use super::Image;
    fn seal(bytes: &mut [u8]) {
        bytes[216..220].fill(0);
        let mut total: u64 = bytes
            .chunks(2)
            .map(|word| u64::from(word[0]) + (u64::from(*word.get(1).unwrap_or(&0)) << 8))
            .sum();
        while total >> 16 != 0 {
            total = (total & 65535) + (total >> 16);
        }
        let stored = (total as u32).wrapping_add(bytes.len() as u32);
        bytes[216..220].copy_from_slice(&stored.to_le_bytes());
    }
    #[test]
    fn delta_matches_full_checksum_for_edits_growth_and_odd_truncation() {
        let mut base: Vec<u8> = (0..12001).map(|n| (n * 73) as u8).collect();
        base[..2].copy_from_slice(b"MZ");
        base[60..64].copy_from_slice(&128u32.to_le_bytes());
        base[128..132].copy_from_slice(b"PE\0\0");
        seal(&mut base);
        for len in [513, 4095, 4096, 4097, 12000, 12001, 16003] {
            let mut expected = base.clone();
            expected.resize(len, 0);
            let mut image = Image::new(&base);
            image.resize(len);
            for (at, bytes) in [
                (300, vec![19, 7, 81]),
                (4093, vec![3; 9]),
                (len - 3, vec![1, 2, 3]),
            ] {
                if at + bytes.len() <= len {
                    expected[at..at + bytes.len()].copy_from_slice(&bytes);
                    image.write(at, &bytes).unwrap();
                }
            }
            seal(&mut expected);
            let _ = image.refresh_pe_checksum().unwrap();
            assert_eq!(
                image.read(216, 4).unwrap().as_ref(),
                &expected[216..220],
                "length {len}"
            );
        }
    }
}
