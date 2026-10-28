pub mod export_versions;
pub mod groups;
use bald_args_elf::HashStyle;
use bald_elf_hash::{elf_hash, gnu_hash};
use bald_input_types::DsoId;
use rustc_hash::FxHashSet;

pub mod binding;
pub mod collected;
pub mod needed;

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
    // Tiny names and an immediate marker are cheaper than a dispatched search.
    let marker = if name.len() <= 4 || name.first() == Some(&b'@') {
        name.iter().position(|&b| b == b'@')
    } else {
        bald_byte_search::find(b'@', name)
    };
    match marker {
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
                elf = (elf & 0x0fff_ffff) ^ ((elf >> 24) & 0xf0);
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
            .position(|dso| dso.soname.as_slice() == reference.name)
            && available.insert(identities[provider])
        {
            added.push(identities[provider]);
        }
    }
    added
}

/// The libraries whose references the output answers for: run as GNU ld,
/// those `needed::kept_by_selection` keeps, on the line or loaded for
/// DT_NEEDED; run as ld.lld (`lld`), those on the line that selection kept.
pub fn kept_libraries<'a, 'link>(
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    used_dsos: &FxHashSet<DsoId>,
    needed: &'a needed::NeededLibraries<'link>,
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
    match needed::kept_by_selection(dsos, used_dsos, needed) {
        Some(kept) => kept.libraries(dsos, needed),
        None => dsos.iter().chain(&needed.libraries).collect(),
    }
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

pub mod undefined;

/// Locate the regular input owning a definition for a DSO diagnostic.
/// COMMON ownership is needed only on the non-exported diagnostic path.
pub fn definition_file<'link>(
    files: &[bald_input_types::FileRef<'link>],
    resolution: &bald_resolve_types::Resolution<'link>,
    id: bald_input_types::GlobalId,
) -> Option<bald_input_types::FileRef<'link>> {
    use bald_resolve_types::Definition;
    match resolution.globals[id.index()].def {
        Definition::Section(reference) => Some(files[reference.file.index()]),
        Definition::Common { .. } => files.iter().enumerate().find_map(|(index, file)| {
            resolution.file_globals[index]
                .iter()
                .enumerate()
                .any(|(local, &global)| {
                    global == id && file.symbols[file.first_global + local].is_common()
                })
                .then_some(*file)
        }),
        Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => None,
    }
}

/// An exported default version of this particular symbol, rather than a
/// different versioned name that happens to live in the same object.
pub fn default_version_alias(
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    id: bald_input_types::GlobalId,
) -> Option<bald_input_types::GlobalId> {
    let global = &resolution.globals[id.index()];
    let bald_resolve_types::Definition::Section(def) = global.def else {
        return None;
    };
    let file = &files[def.file.index()];
    if !file.versioned_globals {
        return None;
    }
    let symbol = &file.symbols[def.sym.index()];
    file.symbols[file.first_global..]
        .iter()
        .find_map(|candidate| {
            let name = file.sym_name(candidate);
            let version = name.strip_prefix(global.name)?.strip_prefix(b"@@")?;
            if version.is_empty()
                || candidate.is_undef()
                || candidate.st_shndx != symbol.st_shndx
                || candidate.st_value != symbol.st_value
            {
                return None;
            }
            resolution.lookup_idx(name)
        })
}
