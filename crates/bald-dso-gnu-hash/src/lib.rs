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

/// A 64-bit `.gnu.hash` section.
#[derive(Clone, Copy)]
pub struct GnuHash<'a> {
    symoffset: u32,
    shift: u32,
    bloom: &'a [u64],
    buckets: &'a [u32],
    chains: &'a [u32],
}

impl<'a> GnuHash<'a> {
    /// The table in `bytes`, for a `.dynsym` of `symbols` entries; `None` when
    /// it is malformed, misaligned or does not cover the symbol table.
    pub fn parse(bytes: &'a [u8], symbols: usize) -> Option<Self> {
        let word = |index: usize| -> Option<u32> {
            Some(u32::from_le_bytes(bytes.get(index * 4..index * 4 + 4)?.try_into().ok()?))
        };
        let (nbuckets, symoffset, bloom_size, shift) = (word(0)?, word(1)?, word(2)?, word(3)?);
        let bloom_start = 16;
        let bloom_end = bloom_start + usize::try_from(bloom_size).ok()?.checked_mul(8)?;
        let buckets_end = bloom_end + usize::try_from(nbuckets).ok()?.checked_mul(4)?;
        let chains_len = symbols.checked_sub(usize::try_from(symoffset).ok()?)?;
        let chains_end = buckets_end + chains_len.checked_mul(4)?;
        if nbuckets == 0 || bloom_size == 0 || shift >= 64 || chains_end > bytes.len() {
            return None;
        }
        Some(GnuHash {
            symoffset,
            shift,
            bloom: bytemuck::try_cast_slice(&bytes[bloom_start..bloom_end]).ok()?,
            buckets: bytemuck::try_cast_slice(&bytes[bloom_end..buckets_end]).ok()?,
            chains: bytemuck::try_cast_slice(&bytes[buckets_end..chains_end]).ok()?,
        })
    }

    /// The first symbol index the table covers.
    pub fn symoffset(&self) -> usize {
        self.symoffset as usize
    }

    /// Indices of the symbols whose GNU hash is `hash`, ascending.
    pub fn candidates(&self, hash: u32) -> impl Iterator<Item = usize> + 'a {
        let word = self.bloom[(hash / 64) as usize % self.bloom.len()];
        let mask = (1u64 << (hash % 64)) | (1u64 << ((hash >> self.shift) % 64));
        let start = if word & mask == mask { self.buckets[(hash % self.buckets.len() as u32) as usize] } else { 0 };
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
    hash: GnuHash<'a>,
}

impl<'a> Lookup<'a> {
    /// A lookup equivalent to the eager map, or `None` when the table cannot
    /// vouch for every definition: a visible definition below `symoffset`
    /// (which the hash never reaches), or an `@` among the dynamic strings
    /// (a name the eager map would also index as `base@version`).
    pub fn new(
        syms: &'a [Sym],
        strtab: &'a [u8],
        versym: Option<&'a [u16]>,
        versions: &'a [Option<&'a [u8]>],
        first_global: usize,
        machine: u16,
        hash: GnuHash<'a>,
    ) -> Option<Self> {
        let lookup = Lookup { syms, strtab, versym, versions, first_global, sparc: machine == EM_SPARCV9, hash };
        let uncovered = (0..hash.symoffset().min(syms.len())).any(|index| lookup.visible(index).is_some());
        (!uncovered && memchr::memchr(b'@', strtab).is_none()).then_some(lookup)
    }

    /// The name of a definition the eager map indexes, with its versym entry.
    fn visible(&self, index: usize) -> Option<(&'a [u8], u16)> {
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

    /// The symbol index `name` resolves to, as `SharedObject::defs` would.
    pub fn find(&self, name: &[u8]) -> Option<usize> {
        let mut weak = None;
        for index in self.hash.candidates(bald_elf_hash::gnu_hash(name)) {
            if let Some((candidate, raw)) = self.visible(index)
                && candidate == name
                && raw & VERSYM_HIDDEN == 0
            {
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
        self.hash.candidates(bald_elf_hash::gnu_hash(base)).find(|&index| {
            self.visible(index).is_some_and(|(candidate, raw)| {
                let ndx = raw & !VERSYM_HIDDEN;
                candidate == base
                    && ndx > VER_NDX_GLOBAL
                    && self.versions.get(usize::from(ndx)).copied().flatten() == Some(version)
            })
        })
    }
}
