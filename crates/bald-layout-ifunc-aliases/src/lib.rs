//! Preserve canonical IFUNC addresses through linker-defined aliases.
use bald_input_types::GlobalId;
use bald_layout_types::IpltTable;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;
pub fn canonicalize(resolution: &Resolution<'_>, iplt: &mut IpltTable, global_flags: &mut [u8]) {
    // LLD evaluates aliases after canonicalizing directly referenced IFUNCs.
    // Reuse the original slot: an alias must never acquire a second address.
    if !iplt.canonical.is_empty() {
        let mut definitions = FxHashMap::default();
        for &target in &iplt.canonical {
            if let bald_got_types::GotTarget::Global(id) = target
                && let Definition::Section(origin) = resolution.globals[id.index()].def
            {
                definitions.insert(origin, iplt.slots[&target]);
            }
        }
        for (index, global) in resolution.globals.iter().enumerate() {
            if let Definition::Section(origin) = global.def
                && let Some(&slot) = definitions.get(&origin)
            {
                let id = GlobalId::from_usize_unchecked(index);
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

/// Whether a GOT address is the resolver result rather than a canonical stub.
#[inline]
pub fn resolver_got(arch: bald_elf_types::Arch, lld: bool, pic: bool, direct: bool) -> bool {
    use bald_elf_types::Arch;
    if lld {
        return arch == Arch::X86_64 && pic || arch.is_aarch64() || arch.is_riscv();
    }
    // Fixed i386 images keep canonical stub addresses in ordinary GOT words.
    (arch.is_aarch64() || arch.is_riscv() || matches!(arch, Arch::X86_64 | Arch::X86))
        && (pic || !direct && arch != Arch::X86)
}

#[inline]
pub fn is_ifunc(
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
