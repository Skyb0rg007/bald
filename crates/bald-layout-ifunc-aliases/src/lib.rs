//! Preserve canonical IFUNC addresses through linker-defined aliases.
pub mod exported;
pub mod got;
pub mod lld;
use bald_input_types::{FileRef, GlobalId, InputSymbolId};
use bald_layout_types::{IpltSlotId, IpltTable};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
pub fn canonicalize(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    iplt: &mut IpltTable,
    global_flags: &mut [u8],
    lld: bool,
) {
    // LLD evaluates aliases after canonicalizing directly referenced IFUNCs.
    // Reuse the original slot: an alias must never acquire a second address.
    if !iplt.canonical.is_empty() {
        let mut aliased_canonical = false;
        let mut canonical_globals = 0;
        for &target in &iplt.canonical {
            if let bald_got_types::GotTarget::Global(id) = target
                && let Definition::Section(origin) = resolution.globals[id.index()].def
            {
                global_flags[id.index()] &= !bald_reloc_scan::GF_IFUNC;
                canonical_globals += 1;
                aliased_canonical |= !lld && !owns_definition(files, resolution, id, origin);
            }
        }
        // Ordinary canonical definitions already own their slot. Only a second
        // spelling of a definition needs an origin index. If a directly used
        // spelling is itself an alias, retain the full slot-unification walk.
        let mut definitions =
            aliased_canonical.then(|| definition_slots(files, resolution, iplt, canonical_globals, lld));
        for (index, global) in resolution.globals.iter().enumerate() {
            let Definition::Section(origin) = global.def else { continue };
            let id = GlobalId::from_usize_unchecked(index);
            if !aliased_canonical
                && (owns_definition(files, resolution, id, origin)
                    || files[origin.file.index()].symbols[origin.sym.index()].sym_type()
                        != bald_elf_types::STT_GNU_IFUNC)
            {
                continue;
            }
            let definitions =
                definitions.get_or_insert_with(|| definition_slots(files, resolution, iplt, canonical_globals, lld));
            if let Some(&slot) = definitions.get(&origin) {
                let target = bald_got_types::GotTarget::global(id);
                iplt.canonical.insert(target);
                iplt.slots.insert(target, slot);
                global_flags[index] &= !bald_reloc_scan::GF_IFUNC;
            }
        }
        let mut aliases: FxHashMap<GlobalId, Vec<GlobalId>> = FxHashMap::default();
        for symbol in &resolution.script_symbols {
            if symbol.sym_type != bald_elf_types::STT_GNU_IFUNC {
                continue;
            }
            let base = symbol.alias.or(match symbol.section {
                bald_resolve_types::ScriptSection::RelativeTo(id) => Some(id),
                bald_resolve_types::ScriptSection::Absolute | bald_resolve_types::ScriptSection::Evaluated => None,
            });
            if let Some(base) = base {
                aliases.entry(base).or_default().push(symbol.global);
            }
        }
        if aliases.is_empty() {
            return;
        }
        let mut pending: Vec<_> = iplt
            .canonical
            .iter()
            .filter_map(|target| match target {
                bald_got_types::GotTarget::Global(id) => Some(*id),
                bald_got_types::GotTarget::Local(..) => None,
            })
            .collect();
        while let Some(base) = pending.pop() {
            let Some(children) = aliases.remove(&base) else {
                continue;
            };
            let slot = iplt.slots[&bald_got_types::GotTarget::global(base)];
            for id in children {
                let target = bald_got_types::GotTarget::global(id);
                if iplt.canonical.insert(target) {
                    iplt.slots.insert(target, slot);
                    global_flags[id.index()] &= !bald_reloc_scan::GF_IFUNC;
                    pending.push(id);
                }
            }
        }
    }
}

#[inline]
fn owns_definition(files: &[FileRef<'_>], resolution: &Resolution<'_>, id: GlobalId, origin: InputSymbolId) -> bool {
    origin
        .sym
        .index()
        .checked_sub(files[origin.file.index()].first_global)
        .and_then(|index| resolution.file_globals[origin.file.index()].get(index))
        == Some(&id)
}

fn definition_slots(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    iplt: &IpltTable,
    capacity: usize,
    lld: bool,
) -> FxHashMap<InputSymbolId, IpltSlotId> {
    let mut definitions = FxHashMap::with_capacity_and_hasher(capacity, Default::default());
    for &target in &iplt.canonical {
        if let bald_got_types::GotTarget::Global(id) = target
            && let Definition::Section(origin) = resolution.globals[id.index()].def
            && (!lld || owns_definition(files, resolution, id, origin))
        {
            definitions.insert(origin, iplt.slots[&target]);
        }
    }
    definitions
}

/// GNU gives distinct directly addressed names distinct canonical stubs,
/// even when they resolve through the same native IFUNC resolver. Split only
/// conflicting slots, in first direct-demand order, before slot ranking.
pub fn split_direct_slots(iplt: &mut IpltTable, ordered: &[bald_got_types::GotTarget]) -> bool {
    if ordered.len() < 2 || iplt.slots.len() == iplt.keys.len() {
        return true;
    }
    let mut owners = FxHashMap::with_capacity_and_hasher(ordered.len(), Default::default());
    for &target in ordered {
        let slot = iplt.slots[&target];
        if let Some(&owner) = owners.get(&slot) {
            if owner == target {
                continue;
            }
            // The old representative may itself be the name getting a new
            // slot. Keep each keys[index] mapped back to that same index.
            iplt.keys[slot.index()] = owner;
            iplt.slots.remove(&target);
            if !iplt.try_add(target) {
                return false;
            }
            owners.insert(iplt.slots[&target], target);
        } else {
            owners.insert(slot, target);
        }
    }
    true
}

/// Publish fixed GNU x86-64 direct-address facts without changing resolver
/// flags or canonicalizing other aliases. Call after `canonicalize`: these
/// demands do not require its global walk.
pub fn retain_direct(iplt: &mut IpltTable, direct: FxHashSet<bald_got_types::GotTarget>) {
    if direct.is_empty() {
        return;
    }
    debug_assert!(iplt.canonical.is_empty());
    iplt.canonical = direct;
}

/// Whether a GOT address is the resolver result rather than a canonical stub.
#[inline]
pub fn resolver_got(arch: bald_elf_types::Arch, lld: bool, pic: bool, direct: bool) -> bool {
    use bald_elf_types::Arch;
    if lld {
        return (arch == Arch::X86_64 || arch.is_arm()) && (pic || !direct) || arch.is_aarch64() || arch.is_riscv();
    }
    // Fixed i386 images keep canonical stub addresses in ordinary GOT words.
    (arch.is_aarch64()
        || arch.is_riscv()
        || pic && (arch.is_arm() || matches!(arch, Arch::Ppc64 | Arch::Ppc64Be))
        || matches!(arch, Arch::X86_64 | Arch::X86))
        && (pic || !direct && arch != Arch::X86)
}

/// A tagged native alias uses the same loader-filled resolver slot as its
/// protected GNU export, including under function-only symbolic binding.
#[inline]
pub fn resolver_got_target(
    iplt: &IpltTable,
    target: bald_got_types::GotTarget,
    (arch, lld, pic, direct): (bald_elf_types::Arch, bool, bool, bool),
) -> bool {
    resolver_got(arch, lld, pic, direct)
        || !lld && pic && arch == bald_elf_types::Arch::Sparc64 && iplt.resolver_words.contains(&target)
}

#[inline]
pub(crate) fn is_ifunc(
    files: &[bald_input_types::FileRef<'_>],
    global_flags: &[u8],
    iplt: &IpltTable,
    target: bald_got_types::GotTarget,
) -> bool {
    match target {
        bald_got_types::GotTarget::Global(global) => global_flags[global.index()] & bald_reloc_scan::GF_IFUNC != 0,
        bald_got_types::GotTarget::Local(file, symbol) => {
            files[file.index()].symbols[symbol.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC
                && !iplt.canonical.contains(&target)
        }
    }
}

/// Whether an ordinary address keeps its GOT slot rather than an IFUNC resolver slot.
#[inline]
pub(crate) fn retain_got_address(
    (files, flags, iplt): (&[bald_input_types::FileRef<'_>], &[u8], &IpltTable),
    target: bald_got_types::GotTarget,
    (arch, lld, pic, canonical): (bald_elf_types::Arch, bool, bool, bool),
    has_ifuncs: bool,
    imported: impl Fn(bald_input_types::GlobalId) -> bool,
) -> bool {
    !((has_ifuncs || matches!(target, bald_got_types::GotTarget::Global(_)))
        && is_ifunc(files, flags, iplt, target)
        && !matches!(target, bald_got_types::GotTarget::Global(global) if imported(global))
        && resolver_got_target(iplt, target, (arch, lld, pic, canonical && iplt.canonical.contains(&target))))
}
