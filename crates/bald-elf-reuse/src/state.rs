//! Explicit planned dependencies for one ELF section's transformations.
use crate::scope::Scope;
use bald_layout_types::{GotEntry, GotTarget};
use bald_output_apply_types::RelocationLayout;
use bald_relink_reuse::Key;
use bald_resolve_types::Resolution;
fn target(k: &mut Key, target: GotTarget) {
    match target {
        GotTarget::Global(g) => {
            k.word(0);
            k.word(g.index() as u64);
        }
        GotTarget::Local(f, s) => {
            k.word(1);
            k.word(f.index() as u64);
            k.word(s.index() as u64);
        }
    }
}
pub fn key(l: RelocationLayout<'_, '_>, r: &Resolution<'_>, scope: &Scope) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(b"elf-relocation-state-v4");
    k.bytes(&scope.metadata);
    for n in [
        l.arch as u64,
        l.got_addr,
        l.got_base,
        l.tp_addr,
        l.tls_vaddr,
        l.shared as u64,
        l.pie as u64,
        l.dynamic_addr,
        l.igot_addr,
        l.x86_relax as u64,
        l.x86_call_nop.byte as u64,
        l.x86_call_nop.suffix as u64,
        l.many_merge_frags as u64,
    ] {
        k.word(n);
    }
    k.optional(l.gp_addr);
    k.bytes(format!("{:?}", l.arm).as_bytes());
    for &i in &scope.outputs {
        let s = &l.outsecs[i];
        k.word(i as u64);
        k.bytes(&s.name);
        k.word(s.addr);
        // Stub classification observes extents; ordinary relocation arithmetic
        // observes an output address, not unrelated successors' geometry.
        if matches!(s.name.as_ref(), b".plt" | b".iplt" | b".igot") {
            for n in [s.size, s.align, s.flags, s.sh_type as u64] {
                k.word(n);
            }
        }
    }
    for &id in &scope.sections {
        let p = l.placements[id.file().index()][id.section().index()];
        k.word(id.file().get() as u64);
        k.word(id.section().get() as u64);
        k.bytes(format!("{:?}", p.out_sec).as_bytes());
        k.word(p.offset);
        k.word(l.deletions.ranges(id).len() as u64);
        for &(start, count) in l.deletions.ranges(id) {
            k.word(start as u64);
            k.word(count as u64);
        }
        if let Some(d) = l.deletions.section(id) {
            k.word(d.register_rebases().len() as u64);
            for &(offset, register) in d.register_rebases() {
                k.word(offset as u64);
                k.word(register as u64);
            }
        } else {
            k.word(0);
        }
        if let Some(flip) = l.x86_jump_flips.get(&id) {
            k.word(1);
            k.word(flip.offset);
            k.word(flip.target_info);
            k.word(flip.target_addend as u64);
        } else {
            k.word(0);
        }
    }
    for &i in &scope.symbols {
        k.word(i as u64);
        k.optional(l.values[scope.file][i].get());
        k.word(l.merge_sym[scope.file][i] as u64);
        if i >= l.files[scope.file].first_global {
            k.word(r.file_globals[scope.file][i - l.files[scope.file].first_global].index() as u64);
        }
    }
    for &i in &scope.merges {
        let map = &l.merge[i];
        k.word(i as u64);
        k.word(map.outsec.index() as u64);
        k.word(map.fragment_count() as u64);
        for f in map.fragments() {
            for n in [f.in_off as u64, f.out_off as u64, f.len as u64] {
                k.word(n);
            }
        }
    }
    let targets: Vec<_> = scope
        .globals
        .iter()
        .map(|&g| GotTarget::Global(bald_input_types::GlobalId::from_usize_unchecked(g)))
        .chain(
            scope
                .symbols
                .iter()
                .filter(|&&i| i < l.files[scope.file].first_global)
                .map(|&i| {
                    GotTarget::Local(
                        bald_input_types::FileId::from_usize_unchecked(scope.file),
                        bald_input_types::SymbolId::from_usize_unchecked(i),
                    )
                }),
        )
        .collect();
    k.optional(l.got.offsets.get(&GotEntry::TlsLdIndex).copied());
    for t in targets {
        target(&mut k, t);
        for kind in [
            GotEntry::Addr as fn(_) -> _,
            GotEntry::TpOff,
            GotEntry::NegTpOff,
            GotEntry::TlsIndex,
            GotEntry::TlsDesc,
        ] {
            k.optional(l.got.offsets.get(&kind(t)).copied());
        }
        let slot = l.iplt.slots.get(&t).map(|s| s.index());
        k.optional(slot.map(|s| s as u64));
        k.optional(slot.and_then(|s| l.iplt_resolvers.get(s).copied()));
    }
    k.word(l.dynamic.is_some() as u64);
    if let Some(d) = l.dynamic {
        for n in [
            d.shared as u64,
            d.loader as u64,
            d.plt_header_size,
            d.plt_entry_size,
        ] {
            k.word(n);
        }
        k.optional(d.plt_sec.map(|s| s.index() as u64));
        for &g in &scope.globals {
            let id = bald_input_types::GlobalId::from_usize_unchecked(g);
            k.word(g as u64);
            k.word(d.preemptible.contains(&id) as u64);
            k.optional(d.plt_addr(l.outsecs, id));
        }
    }
    k.word(l.unapplied.is_some() as u64);
    if let Some(u) = l.unapplied {
        k.word(u.relr as u64);
        for site in u.abs64_sites[scope.file]
            .iter()
            .filter(|site| site.section() == scope.section.section())
        {
            k.word(site.relocation().index() as u64);
        }
    }
    // Shared branch-target canonicalization is consulted by allocated x86/A64
    // calls. ELFv1 descriptors and debug twins have no dependency on this map.
    if matches!(
        l.arch,
        bald_elf_types::Arch::X86_64
            | bald_elf_types::Arch::Aarch64
            | bald_elf_types::Arch::Aarch64Be
    ) && l.files[scope.file].sections[scope.section.section().index()].sh_flags
        & bald_elf_types::SHF_ALLOC
        != 0
    {
        k.word(l.branch_routes.is_some() as u64);
        if let Some(routes) = l.branch_routes {
            k.bytes(format!("{:?}", routes.dependencies()).as_bytes());
        }
    }
    for (name, value) in l.dead_reloc {
        k.bytes(name.as_bytes());
        k.word(*value);
    }
    for &i in &scope.globals {
        k.word(i as u64);
        k.word(l.global_flags[i] as u64);
        k.optional(l.got_addr_off_global[i].map(|o| o.get() as u64));
        let g = &r.globals[i];
        k.bytes(g.name);
        k.bytes(format!("{:?}", g.def).as_bytes());
        k.optional(g.value.get());
    }
    k.finish()
}
