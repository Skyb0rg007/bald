//! A shared library's definitions, looked up through its `.gnu.hash` as the
//! runtime loader does, with the rules `SharedObject::defs` encodes: a base
//! name binds to the first visible strong definition, else the first visible
//! weak one, never a hidden (non-default) version; `base@version` names the
//! first definition of `base` with that version, hidden or not.
//!
//! Only a table that covers every definition the eager map would hold is
//! accepted: see [`Lookup::new`].
use bald_elf_abi::Sym;
use bald_elf_types::{EM_SPARCV9, STB_LOCAL, STB_WEAK, VER_NDX_GLOBAL, VERSYM_HIDDEN};

/// A `.gnu.hash` section, whose bloom words are the file class's width.
#[derive(Clone, Copy)]
pub struct GnuHash<'a> {
    symoffset: u32,
    shift: u32,
    bloom: Bloom<'a>,
    buckets: &'a [u32],
    chains: &'a [u32],
}

/// Bloom filter words: ELFCLASS64's, or ELFCLASS32's, which a widened 32-bit
/// library keeps.
#[derive(Clone, Copy)]
enum Bloom<'a> {
    Wide(&'a [u64]),
    Narrow(&'a [u32]),
}

impl<'a> GnuHash<'a> {
    /// The table in `bytes`, for a `.dynsym` of `symbols` entries, with
    /// 4-byte bloom words when `elf32`; `None` when it is malformed,
    /// misaligned or does not cover the symbol table.
    pub fn parse(bytes: &'a [u8], symbols: usize, elf32: bool) -> Option<Self> {
        let word = |index: usize| -> Option<u32> {
            Some(u32::from_le_bytes(bytes.get(index * 4..index * 4 + 4)?.try_into().ok()?))
        };
        let (nbuckets, symoffset, bloom_size, shift) = (word(0)?, word(1)?, word(2)?, word(3)?);
        let bloom_start = 16;
        let bloom_end = bloom_start + usize::try_from(bloom_size).ok()?.checked_mul(if elf32 { 4 } else { 8 })?;
        let buckets_end = bloom_end + usize::try_from(nbuckets).ok()?.checked_mul(4)?;
        let chains_len = symbols.checked_sub(usize::try_from(symoffset).ok()?)?;
        let chains_end = buckets_end + chains_len.checked_mul(4)?;
        if nbuckets == 0 || bloom_size == 0 || shift >= 32 || chains_end > bytes.len() {
            return None;
        }
        Some(GnuHash {
            symoffset,
            shift,
            bloom: if elf32 {
                Bloom::Narrow(bytemuck::try_cast_slice(&bytes[bloom_start..bloom_end]).ok()?)
            } else {
                Bloom::Wide(bytemuck::try_cast_slice(&bytes[bloom_start..bloom_end]).ok()?)
            },
            buckets: bytemuck::try_cast_slice(&bytes[bloom_end..buckets_end]).ok()?,
            chains: bytemuck::try_cast_slice(&bytes[buckets_end..chains_end]).ok()?,
        })
    }

    /// The first symbol index the table covers.
    fn symoffset(&self) -> usize {
        self.symoffset as usize
    }

    /// Indices of the symbols whose GNU hash is `hash`, ascending.
    fn candidates(&self, hash: u32) -> impl Iterator<Item = usize> + 'a {
        let hit = match self.bloom {
            Bloom::Wide(bloom) => {
                let word = bloom[(hash / 64) as usize % bloom.len()];
                let mask = (1u64 << (hash % 64)) | (1u64 << ((hash >> self.shift) % 64));
                word & mask == mask
            }
            Bloom::Narrow(bloom) => {
                let word = bloom[(hash / 32) as usize % bloom.len()];
                let mask = (1u32 << (hash % 32)) | (1u32 << ((hash >> self.shift) % 32));
                word & mask == mask
            }
        };
        let start = if hit { self.buckets[(hash % self.buckets.len() as u32) as usize] } else { 0 };
        let (chains, symoffset) = (self.chains, self.symoffset as usize);
        let mut next = (start as usize >= symoffset && start != 0).then_some(start as usize);
        std::iter::from_fn(move || {
            loop {
                let index = next?;
                let value = *chains.get(index - symoffset)?;
                next = (value & 1 == 0).then_some(index + 1);
                if value | 1 == hash | 1 {
                    return Some(index);
                }
            }
        })
    }
}

/// Lookups over one library's dynamic symbols.
#[derive(Clone, Copy)]
pub struct Lookup<'a> {
    syms: &'a [Sym],
    strtab: &'a [u8],
    versym: Option<&'a [u16]>,
    /// Version names by definition index (`.gnu.version_d`).
    versions: &'a [Option<&'a [u8]>],
    first_global: usize,
    sparc: bool,
    /// The table, when it covers every definition the eager map would hold.
    hash: Option<GnuHash<'a>>,
}

impl<'a> Lookup<'a> {
    /// The library's definitions, answerable by name ([`Lookup::find`]) when
    /// `hash` covers them all: no visible definition below `symoffset` (which
    /// the hash never reaches) and no `@` among the dynamic strings (a name the
    /// eager map would also index as `base@version`).
    pub fn new(
        syms: &'a [Sym],
        strtab: &'a [u8],
        versym: Option<&'a [u16]>,
        versions: &'a [Option<&'a [u8]>],
        first_global: usize,
        machine: u16,
        hash: Option<GnuHash<'a>>,
    ) -> Self {
        let mut lookup = Lookup { syms, strtab, versym, versions, first_global, sparc: machine == EM_SPARCV9, hash };
        lookup.hash = hash.filter(|hash| {
            !(0..hash.symoffset().min(syms.len())).any(|index| lookup.visible(index).is_some())
                && memchr::memchr(b'@', strtab).is_none()
        });
        lookup
    }

    /// Whether [`Lookup::find`] can answer.
    pub fn hashed(&self) -> bool {
        self.hash.is_some()
    }

    /// Whether symbol `index` is named `name` and is a definition the eager
    /// map indexes; its versym entry if so. Compares in place, without
    /// measuring the name.
    #[inline]
    fn named(&self, index: usize, name: &[u8]) -> Option<u16> {
        let sym = self.syms.get(index)?;
        let start = sym.st_name as usize;
        let end = start.checked_add(name.len())?;
        if name.is_empty() || self.strtab.get(start..end)? != name || self.strtab.get(end) != Some(&0) {
            return None;
        }
        if index < self.first_global
            || (self.sparc && sym.sym_type() == 13)
            || sym.binding() == STB_LOCAL
            || matches!(sym.st_other & 3, 1 | 2)
            || sym.is_undef()
        {
            return None;
        }
        Some(self.versym.and_then(|v| v.get(index).copied()).unwrap_or(0))
    }

    /// The name of a definition the eager map indexes, with its versym entry.
    pub fn visible(&self, index: usize) -> Option<(&'a [u8], u16)> {
        let sym = self.syms.get(index)?;
        if index == 0
            || index < self.first_global
            || (self.sparc && sym.sym_type() == 13)
            || sym.binding() == STB_LOCAL
            || matches!(sym.st_other & 3, 1 | 2)
            || sym.is_undef()
        {
            return None;
        }
        let rest = self.strtab.get(sym.st_name as usize..)?;
        let name = &rest[..memchr::memchr(0, rest).unwrap_or(rest.len())];
        (!name.is_empty()).then(|| (name, self.versym.and_then(|v| v.get(index).copied()).unwrap_or(0)))
    }

    /// Symbol `index`'s `.gnu.version` entry, hidden bit included; 0 without one.
    #[inline]
    pub fn versym(&self, index: usize) -> u16 {
        self.versym.and_then(|v| v.get(index).copied()).unwrap_or(0)
    }

    pub fn symbols(&self) -> &'a [Sym] {
        self.syms
    }

    /// The name of definition version `index`, if `.gnu.version_d` has one.
    pub fn version_name(&self, index: u16) -> Option<&'a [u8]> {
        self.versions.get(usize::from(index)).copied().flatten()
    }

    /// Whether no two definitions claim one key of the eager map: two visible
    /// non-hidden definitions of one name, or two of one name and version.
    /// Such a pair shares a hash, so only symbols of one bucket with equal
    /// hashes are compared. False without a covering table.
    pub fn distinct(&self) -> bool {
        let Some(hash) = self.hash else { return false };
        let symoffset = hash.symoffset();
        let mut chain: Vec<(u32, usize)> = Vec::new();
        for &start in hash.buckets {
            let mut index = start as usize;
            if start == 0 || index < symoffset {
                continue;
            }
            chain.clear();
            while let Some(&value) = hash.chains.get(index - symoffset) {
                chain.push((value | 1, index));
                if value & 1 != 0 {
                    break;
                }
                index += 1;
            }
            for (at, &(value, first)) in chain.iter().enumerate() {
                for &(_, second) in chain[at + 1..].iter().filter(|(other, _)| *other == value) {
                    if let (Some((name, raw)), Some((other, raw_other))) = (self.visible(first), self.visible(second))
                        && name == other
                    {
                        let (ndx, ndx_other) = (raw & !VERSYM_HIDDEN, raw_other & !VERSYM_HIDDEN);
                        let both_default = raw & VERSYM_HIDDEN == 0 && raw_other & VERSYM_HIDDEN == 0;
                        let one_version = ndx > VER_NDX_GLOBAL
                            && ndx_other > VER_NDX_GLOBAL
                            && self.version_name(ndx).is_some()
                            && self.version_name(ndx) == self.version_name(ndx_other);
                        if both_default || one_version {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    /// The symbol index `name` resolves to, as `SharedObject::defs` would;
    /// None as well without a covering table (see [`Lookup::hashed`]).
    pub fn find(&self, name: &[u8]) -> Option<usize> {
        self.find_hashed(name, bald_elf_hash::gnu_hash(name))
    }

    /// [`Lookup::find`] with `name`'s GNU hash already computed, for a caller
    /// that asks many libraries about one name.
    pub fn find_hashed(&self, name: &[u8], name_hash: u32) -> Option<usize> {
        let hash = self.hash?;
        let mut weak = None;
        for index in hash.candidates(name_hash) {
            if self.named(index, name).is_some_and(|raw| raw & VERSYM_HIDDEN == 0) {
                if self.syms[index].binding() != STB_WEAK {
                    return Some(index);
                }
                weak.get_or_insert(index);
            }
        }
        if weak.is_some() {
            return weak;
        }
        let at = memchr::memchr(b'@', name)?;
        let (base, version) = (&name[..at], &name[at + 1..]);
        hash.candidates(bald_elf_hash::gnu_hash(base)).find(|&index| {
            self.named(index, base).is_some_and(|raw| {
                let ndx = raw & !VERSYM_HIDDEN;
                ndx > VER_NDX_GLOBAL && self.version_name(ndx) == Some(version)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One bucket, `symoffset` 1 and one hashed symbol, with bloom words of
    /// `word` bytes.
    fn table(hash: u32, word: usize) -> Vec<u32> {
        let shift = 5;
        let bits = 8 * word as u32;
        let mut words = vec![1, 1, 1, shift];
        let mask = (1u64 << (hash % bits)) | (1u64 << ((hash >> shift) % bits));
        if word == 8 {
            words.extend([mask as u32, (mask >> 32) as u32]);
        } else {
            words.push(mask as u32);
        }
        words.extend([1, hash | 1]);
        words
    }

    #[test]
    fn elf32_tables_read_four_byte_bloom_words() {
        let hash = 0x1234_5677;
        for (elf32, word) in [(true, 4), (false, 8)] {
            let words = table(hash, word);
            let bytes: &[u8] = bytemuck::cast_slice(&words);
            let table = GnuHash::parse(bytes, 2, elf32).unwrap();
            assert_eq!(table.candidates(hash).collect::<Vec<_>>(), [1]);
            assert_eq!(table.candidates(hash ^ 0x8000_0000).count(), 0);
        }
        // Read at the wrong width, a 32-bit table does not cover the symbols.
        let words = table(hash, 4);
        assert!(GnuHash::parse(bytemuck::cast_slice(&words), 2, false).is_none());
    }

    #[test]
    fn shifts_past_the_hash_width_are_refused() {
        let mut words = table(1, 4);
        words[3] = 40;
        assert!(GnuHash::parse(bytemuck::cast_slice(&words), 2, true).is_none());
    }
}
