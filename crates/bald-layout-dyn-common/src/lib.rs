use bald_args_elf::HashStyle;
use bald_elf_hash::{elf_hash, gnu_hash};
use bald_input_types::DsoId;
use rustc_hash::FxHashSet;

/// O(1) name tag for the auto-export Bloom prescreen: length plus the
/// boundary bytes, mixed with one multiply. Deliberately NOT a full-name
/// hash — avoiding that scan for the ~99% of DSO names that cannot match
/// a regular definition is the whole point.
#[inline]
pub fn quick_tag(name: &[u8]) -> u64 {
    let n = name.len();
    let (a, b) = if n >= 8 {
        (
            u64::from_le_bytes(name[..8].try_into().unwrap()),
            u64::from_le_bytes(name[n - 8..].try_into().unwrap()),
        )
    } else {
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(name);
        (u64::from_le_bytes(buf), 0)
    };
    (a ^ b.rotate_left(32) ^ n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Split a possibly-versioned symbol name produced by `.symver`. GNU as
/// encodes the version directly in the name: `foo@VER` is a non-default
/// binding (matched only by an explicit version request), `foo@@VER` is the
/// default (what an unversioned reference binds to). Returns the base name and,
/// when versioned, `(version, is_default)`. The base name is what goes in
/// .dynsym / .gnu.hash and what a version-script pattern matches; the version
/// drives the .gnu.version (versym) index.
pub fn split_symver(name: &[u8]) -> (&[u8], Option<(&[u8], bool)>) {
    match name.iter().position(|&b| b == b'@') {
        Some(at) => {
            let base = &name[..at];
            let rest = &name[at + 1..];
            match rest.split_first() {
                Some((b'@', ver)) => (base, Some((ver, true))),
                _ => (base, Some((rest, false))),
            }
        }
        None => (name, None),
    }
}

/// DSO parsing indexes a versioned definition twice: once by its base name
/// (when it is the default version) and once by a synthetic `base@version`
/// lookup key for explicit requests. The latter is not an ELF symbol alias
/// and must never become an extra copy-relocation export.
pub fn is_version_lookup_key(name: &[u8], version: Option<&[u8]>) -> bool {
    version.is_some_and(|version| {
        name.len() > version.len()
            && name[name.len() - version.len() - 1] == b'@'
            && name[name.len() - version.len()..] == *version
    })
}

/// Compute the requested loader-visible name hashes while `name` is hot.
#[inline]
pub fn dynamic_symbol_hashes(name: &[u8], style: HashStyle) -> (u32, u32) {
    match style {
        HashStyle::Sysv => (elf_hash(name), 0),
        HashStyle::Gnu => (0, gnu_hash(name)),
        HashStyle::Both => {
            let mut elf: u32 = 0;
            let mut gnu: u32 = 5381;
            for &b in name {
                elf = (elf << 4).wrapping_add(b as u32);
                let high = elf & 0xf000_0000;
                elf ^= high >> 24;
                elf &= !high;
                gnu = gnu.wrapping_mul(33).wrapping_add(b as u32);
            }
            (elf, gnu)
        }
    }
}

/// Mark an explicitly retained DSO and the explicitly supplied libraries in
/// its immediate DT_NEEDED list. GNU ld uses that one-hop set to decide whether
/// a repeated --as-needed input needs a direct dependency; it does not recurse
/// through the runtime loader's full dependency closure.
pub fn mark_available_dsos(
    dsos: &[bald_dynamic::SharedObject],
    identities: &[DsoId],
    start: usize,
    available: &mut FxHashSet<DsoId>,
) -> Vec<DsoId> {
    let mut added = Vec::new();
    if available.insert(identities[start]) {
        added.push(identities[start]);
    }
    // Scan even when `start` was already available as somebody else's
    // dependency. Encountering it explicitly now — whether it stays indirect
    // or becomes direct — exposes its immediate dependencies to subsequent
    // --as-needed decisions.
    for reference in &dsos[start].refs {
        if reference.kind != bald_dynamic::DsoRefKind::Needed {
            continue;
        }
        if let Some(provider) = dsos
            .iter()
            .position(|dso| dso.soname.as_bytes() == reference.name)
            && available.insert(identities[provider])
        {
            added.push(identities[provider]);
        }
    }
    added
}

/// The sonames of the libraries an output keeps, which GNU ld loads the
/// symbols of: those linked unconditionally, the --as-needed ones selection
/// kept (`used_dsos`), and, transitively, what a kept one names in
/// DT_NEEDED, whether on the line or among the libraries loaded for
/// DT_NEEDED (`needed`). None when it keeps every library on the line, and
/// so every library loaded for one.
pub fn kept_sonames<'a>(
    dsos: &'a [bald_dynamic::SharedObject<'_>],
    used_dsos: &FxHashSet<DsoId>,
    needed: &'a [bald_dynamic::SharedObject<'_>],
) -> Option<FxHashSet<&'a [u8]>> {
    let kept_at = |index: usize| {
        !dsos[index].as_needed || used_dsos.contains(&DsoId::from_usize_unchecked(index))
    };
    if (0..dsos.len()).all(kept_at) {
        return None;
    }
    let roots = (0..dsos.len())
        .filter(|&index| kept_at(index))
        .map(|index| dsos[index].soname.as_bytes());
    Some(needed_closure(roots, dsos, needed))
}

/// The libraries whose references the output answers for: run as GNU ld,
/// those `kept_sonames` names, on the line or loaded for DT_NEEDED; run as
/// ld.lld (`lld`), those on the line that selection kept.
pub fn kept_libraries<'a, 'link>(
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    used_dsos: &FxHashSet<DsoId>,
    needed: &'a [bald_dynamic::SharedObject<'link>],
    lld: bool,
) -> Vec<&'a bald_dynamic::SharedObject<'link>> {
    if lld {
        let kept_at = |index: usize| {
            !dsos[index].as_needed || used_dsos.contains(&DsoId::from_usize_unchecked(index))
        };
        return (0..dsos.len())
            .filter(|&i| kept_at(i))
            .map(|i| &dsos[i])
            .collect();
    }
    let kept = kept_sonames(dsos, used_dsos, needed);
    (dsos.iter().chain(needed))
        .filter(|dso| (kept.as_ref()).is_none_or(|kept| kept.contains(dso.soname.as_bytes())))
        .collect()
}

/// `roots` and, transitively, every soname they name in DT_NEEDED: a
/// library on the line answers to its soname, one loaded for DT_NEEDED to
/// the name it was loaded for.
pub fn needed_closure<'a>(
    roots: impl Iterator<Item = &'a [u8]>,
    dsos: &'a [bald_dynamic::SharedObject<'_>],
    needed: &'a [bald_dynamic::SharedObject<'_>],
) -> FxHashSet<&'a [u8]> {
    let mut kept = FxHashSet::default();
    let mut pending: Vec<&[u8]> = roots.collect();
    while let Some(soname) = pending.pop() {
        if !kept.insert(soname) {
            continue;
        }
        let named = (dsos.iter().chain(needed)).filter(|dso| dso.soname.as_bytes() == soname);
        pending.extend(named.flat_map(|dso| dso.needed.iter().copied()));
    }
    kept
}

/// A negative-only screen for costly full-name lookups. A hit must always be
/// followed by the caller's exact lookup; boundary-tag collisions are harmless.
pub struct NameFilter {
    words: Vec<u64>,
    mask: usize,
}

impl NameFilter {
    pub fn new(names: usize) -> Self {
        let bits = names
            .min(1 << 17)
            .saturating_mul(16)
            .next_power_of_two()
            .clamp(1024, 1 << 21);
        Self {
            words: vec![0; bits / 64],
            mask: bits - 1,
        }
    }

    #[inline]
    fn bit(&self, name: &[u8]) -> usize {
        (quick_tag(name) >> 32) as usize & self.mask
    }

    pub fn insert(&mut self, name: &[u8]) {
        let bit = self.bit(name);
        self.words[bit / 64] |= 1 << (bit % 64);
    }

    pub fn may_contain(&self, name: &[u8]) -> bool {
        let bit = self.bit(name);
        self.words[bit / 64] & (1 << (bit % 64)) != 0
    }
}

#[cfg(test)]
mod filter_tests {
    use super::NameFilter;

    #[test]
    fn filter_never_rejects_inserted_names() {
        let names: Vec<_> = (0..10000).map(|i| format!("symbol_{i}_suffix")).collect();
        let mut filter = NameFilter::new(names.len());
        for name in &names {
            filter.insert(name.as_bytes());
        }
        assert!(names.iter().all(|name| filter.may_contain(name.as_bytes())));
        filter.insert(b"");
        assert!(filter.may_contain(b""));
    }
}
