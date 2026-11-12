//! Query unloaded lazy definitions only when an edit introduces a reference.
use crate::Others;
use rustc_hash::FxHashSet;
use std::io::Read as _;

impl Others<'_, '_, '_> {
    /// An unselected start-lib object or thin member can precede the old
    /// provider: its extraction and binding need command-line resolution.
    /// Thin indices are small and read without mapping their member files.
    pub fn lazy_defines(&self, names: &FxHashSet<Vec<u8>>) -> Result<bool, String> {
        if !self.loose_defining(&|name| names.contains(name))?.is_empty() {
            return Ok(true);
        }
        // The cache already identifies thin containers. Do not open those
        // thousands of files in `all`, which ordinary body edits call too.
        let noted = self.noted();
        for (key, entry) in self.loaded.index.iter() {
            if !entry.patch.starts_with(b"BELFTH\0\x01") {
                continue;
            }
            let path = std::str::from_utf8(key).map_err(|_| "a thin archive path is unreadable")?;
            if noted.is_some_and(|noted| !noted.contains(path)) {
                continue;
            }
            let mut renamed = self.changes.cache.rename.iter().flat_map(|rename| &rename.renamed);
            let path = renamed.find(|(before, _)| before == path).map_or(path, |(_, now)| now.as_str());
            if thin_defines(path, names).ok_or_else(|| format!("thin archive index {path} is unreadable"))? {
                return Ok(true);
            }
        }
        // A changed container has not acquired its new membership record yet.
        if self.changes.files.iter().any(|file| file.data.starts_with(bald_ar::THIN_MAGIC)) {
            return Ok(true);
        }
        Ok(false)
    }
}

fn thin_defines(path: &str, names: &FxHashSet<Vec<u8>>) -> Option<bool> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut head = [0; 68];
    file.read_exact(&mut head).ok()?;
    (head[..8] == *bald_ar::THIN_MAGIC).then_some(())?;
    let header = bald_ar::Header::at(&head, 8).ok()?;
    let width = if header.name_field().starts_with(b"/ ") {
        4
    } else if header.name_field().starts_with(b"/SYM64/") {
        8
    } else {
        return None;
    };
    let size = bald_ar::decimal_field(header.size_field()).filter(|&size| size <= 1 << 28)?;
    let mut data = vec![0; size];
    file.read_exact(&mut data).ok()?;
    index_defines(&data, width, names)
}

fn index_defines(data: &[u8], width: usize, names: &FxHashSet<Vec<u8>>) -> Option<bool> {
    let count = match width {
        4 => u64::from(u32::from_be_bytes(data.get(..4)?.try_into().ok()?)),
        8 => u64::from_be_bytes(data.get(..8)?.try_into().ok()?),
        _ => return None,
    };
    let count = usize::try_from(count).ok()?;
    let start = count.checked_add(1)?.checked_mul(width)?;
    let mut strings = data.get(start..)?;
    for _ in 0..count {
        let length = strings.iter().position(|&byte| byte == 0)?;
        if names.contains(&strings[..length]) {
            return Some(true);
        }
        strings = strings.get(length + 1..)?;
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::index_defines;
    use rustc_hash::FxHashSet;

    #[test]
    fn thin_indices_match_complete_names_in_both_offset_widths() {
        for width in [4, 8] {
            let mut data = vec![0; 3 * width];
            data[width - 1] = 2;
            data.extend_from_slice(b"function\0other\0");
            for (name, expected) in [("function", true), ("other", true), ("fun", false), ("missing", false)] {
                let names = [name.as_bytes().to_vec()].into_iter().collect();
                assert_eq!(index_defines(&data, width, &names), Some(expected));
            }
            data.pop();
            assert_eq!(index_defines(&data, width, &FxHashSet::default()), None);
        }
    }

    #[test]
    fn truncated_and_overflowing_indices_do_not_prove_a_provider_absent() {
        let names = [b"function".to_vec()].into_iter().collect();
        assert_eq!(index_defines(&[], 4, &names), None);
        assert_eq!(index_defines(&u64::MAX.to_be_bytes(), 8, &names), None);
        assert_eq!(index_defines(&u32::MAX.to_be_bytes(), 4, &names), None);
        assert_eq!(index_defines(&[0; 8], 3, &names), None);
    }
}
