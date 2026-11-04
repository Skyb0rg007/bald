use anyhow::{Context, Result, ensure};
use bald_ctf_types::Limits;

pub const MAGIC: &[u8; 8] = b"BCTFREL2";
pub const MAX_PLAN: usize = 64 << 20;

pub fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

pub fn strings(data: &[u8]) -> Option<(usize, &[u8])> {
    // GNU CTF_VERSION_3 has wire version 4. Compressed or dynamic strings
    // require the full reader, and are deliberately outside this proof.
    let header = data.get(..4)?;
    if header[..3] != [0xf2, 0xdf, 4] || !matches!(header[3], 2 | 6) {
        return None;
    }
    // Unindexed tables select ELF symbols using their kind/value context.
    // Only complete explicit indexes make the stored string context sufficient.
    let object = word(data, 20)?;
    let function = word(data, 24)?;
    let object_index = word(data, 28)?;
    let function_index = word(data, 32)?;
    let variable = word(data, 36)?;
    if function.checked_sub(object)? != function_index.checked_sub(object_index)?
        || object_index.checked_sub(function)? != variable.checked_sub(function_index)?
    {
        return None;
    }
    let at = 52usize.checked_add(word(data, 44)? as usize)?;
    let size = word(data, 48)? as usize;
    if at < 52 || at.checked_add(size)? != data.len() {
        return None;
    }
    let strings = data.get(at..)?;
    (strings.first() == Some(&0) && strings.last() == Some(&0)).then_some((at, strings))
}

pub fn within(bounds: [usize; 5], limits: Limits) -> bool {
    bounds
        .into_iter()
        .zip([limits.max_bytes, limits.max_strings, limits.max_types, limits.max_references, limits.max_dictionaries])
        .all(|(used, limit)| used <= limit)
}

pub fn put32(output: &mut Vec<u8>, value: usize) -> Result<()> {
    output.extend_from_slice(&u32::try_from(value)?.to_le_bytes());
    Ok(())
}

pub fn put64(output: &mut Vec<u8>, value: usize) -> Result<()> {
    output.extend_from_slice(&u64::try_from(value)?.to_le_bytes());
    Ok(())
}

pub fn blob(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    put32(output, value.len())?;
    output.extend_from_slice(value);
    Ok(())
}

pub struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }
    pub fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(size).context("CTF proof extent overflow")?;
        let value = self.data.get(self.at..end).context("truncated CTF proof")?;
        self.at = end;
        Ok(value)
    }
    pub fn word(&mut self) -> Result<usize> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?) as usize)
    }
    pub fn wide(&mut self) -> Result<usize> {
        Ok(usize::try_from(u64::from_le_bytes(self.take(8)?.try_into()?))?)
    }
    pub fn blob(&mut self) -> Result<&'a [u8]> {
        let size = self.word()?;
        self.take(size)
    }
    pub fn rows(&mut self, count: usize, width: usize) -> Result<&'a [u8]> {
        self.take(count.checked_mul(width).context("CTF proof count overflow")?)
    }
    pub fn end(self) -> Result<()> {
        ensure!(self.at == self.data.len(), "CTF proof trailing bytes");
        Ok(())
    }
}
