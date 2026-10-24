use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

pub struct Strtab {
    bytes: Vec<u8>,
    map: FxHashMap<Vec<u8>, u32>,
}

impl Strtab {
    pub fn new() -> Self {
        // Index 0 is the empty string, which is what `n_strx == 0` means.
        Strtab {
            bytes: vec![0],
            map: FxHashMap::default(),
        }
    }
    pub fn intern(&mut self, name: &[u8]) -> Result<u32> {
        if name.is_empty() {
            return Ok(0);
        }
        if let Some(&off) = self.map.get(name) {
            return Ok(off);
        }
        let off =
            u32::try_from(self.bytes.len()).context("Mach-O -r string table exceeds 4 GiB")?;
        let new_len = self
            .bytes
            .len()
            .checked_add(name.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O -r string-table size exceeds usize")?;
        u32::try_from(new_len).context("Mach-O -r string table exceeds 4 GiB")?;
        self.bytes.extend_from_slice(name);
        self.bytes.push(0);
        self.map.insert(name.to_vec(), off);
        Ok(off)
    }
}

impl Default for Strtab {
    fn default() -> Self {
        Self::new()
    }
}
