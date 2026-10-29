//! ELF class and byte order for post-link rewriting.
use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_error::implementation::integer_context as int_context;

#[derive(Clone, Copy, Debug)]
pub struct Format {
    pub endian: Endian,
    pub is64: bool,
}

impl Format {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.get(..4) != Some(b"\x7fELF") {
            bail!("output is not an ELF image");
        }
        let is64 = match data.get(4) {
            Some(1) => false,
            Some(2) => true,
            _ => bail!("unsupported ELF class"),
        };
        let endian = match data.get(5) {
            Some(1) => Endian::Little,
            Some(2) => Endian::Big,
            _ => bail!("unsupported ELF byte order"),
        };
        Ok(Self { endian, is64 })
    }

    pub fn ehdr_size(self) -> usize {
        if self.is64 { 64 } else { 52 }
    }
    pub fn phdr_size(self) -> usize {
        if self.is64 { 56 } else { 32 }
    }
    pub fn shdr_size(self) -> usize {
        if self.is64 { 64 } else { 40 }
    }
    pub fn word_size(self) -> usize {
        if self.is64 { 8 } else { 4 }
    }
    pub fn shoff_at(self) -> usize {
        if self.is64 { 40 } else { 32 }
    }
    pub fn shnum_at(self) -> usize {
        if self.is64 { 60 } else { 48 }
    }
    pub fn shstrndx_at(self) -> usize {
        self.shnum_at() + 2
    }
    pub fn sh_size_at(self) -> usize {
        if self.is64 { 32 } else { 20 }
    }
    pub fn sh_link_at(self) -> usize {
        if self.is64 { 40 } else { 24 }
    }

    pub fn word(self, data: &[u8], at: usize) -> Option<u64> {
        if self.is64 {
            self.endian.read64(data, at)
        } else {
            self.endian.read32(data, at).map(u64::from)
        }
    }

    pub fn word_bytes(self, value: u64) -> Result<Vec<u8>> {
        Ok(if self.is64 {
            self.endian.bytes64(value).to_vec()
        } else {
            self.endian
                .bytes32(
                    u32::try_from(value).map_err(|e| int_context(e, "ELF32 field exceeds u32"))?,
                )
                .to_vec()
        })
    }

    pub fn append_word(self, out: &mut Vec<u8>, value: u64) -> Result<()> {
        if self.is64 {
            out.extend_from_slice(&self.endian.bytes64(value));
        } else {
            out.extend_from_slice(&self.endian.bytes32(
                u32::try_from(value).map_err(|e| int_context(e, "ELF32 field exceeds u32"))?,
            ));
        }
        Ok(())
    }

    pub fn patch_header(self, out: &mut [u8], shoff: u64, count: u16, names: u16) -> Result<()> {
        for (at, bytes) in self.header_updates(shoff, count, names)? {
            let at = at as usize;
            out.get_mut(at..at + bytes.len())
                .context("truncated ELF header")?
                .copy_from_slice(&bytes);
        }
        Ok(())
    }

    pub fn patch_filesz(self, out: &mut [u8], phoff: usize, index: usize, size: u64) -> Result<()> {
        let at = index
            .checked_mul(self.phdr_size())
            .and_then(|offset| phoff.checked_add(offset))
            .and_then(|offset| offset.checked_add(if self.is64 { 32 } else { 16 }))
            .context("ELF program-header offset overflows usize")?;
        let bytes = self.word_bytes(size)?;
        let end = at
            .checked_add(bytes.len())
            .context("ELF program-header range overflows usize")?;
        out.get_mut(at..end)
            .context("ELF p_filesz field is outside the rewritten image")?
            .copy_from_slice(&bytes);
        Ok(())
    }

    pub fn header_updates(self, shoff: u64, count: u16, names: u16) -> Result<[(u64, Vec<u8>); 3]> {
        Ok([
            (self.shoff_at() as u64, self.word_bytes(shoff)?),
            (self.shnum_at() as u64, self.endian.bytes16(count).to_vec()),
            (
                self.shstrndx_at() as u64,
                self.endian.bytes16(names).to_vec(),
            ),
        ])
    }
}
