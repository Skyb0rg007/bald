//! Explicit planned dependencies for one ELF section's transformations.
use crate::scope::Scope;
use bald_got_types::{GotEntry, GotTarget};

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
    k.bytes(b"elf-relocation-state-v8");
    k.bytes(&scope.metadata);
    let unallocated = l.files[scope.file].sections[scope.section.section().index()].sh_flags
        & bald_elf_types::SHF_ALLOC
        == 0;
    if unallocated {
        // LLD's debug TLS offsets and ICF tombstones differ from GNU mode.
        k.word(l.lld as u64);
    }
    for n in [
        l.arch as u64,
        l.shared as u64,
        l.pie as u64,
        l.x86_relax as u64,
        l.x86_call_nop.byte as u64,
        l.x86_call_nop.suffix as u64,
    ] {
        k.word(n);
    }
    if scope.needs.got {
        k.word(l.got_addr);
        k.word(l.got_base);
    }
    if scope.needs.tls {
        k.word(l.tp_addr);
        k.word(l.tls_vaddr);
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
        if unallocated && l.lld {
            // Folding can change without moving the target's runtime address.
            // Scope includes both local targets and selected global definitions.
            k.word(l.icf_folded.contains(&id) as u64);
        }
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
        k.word((l.symbol_flags[scope.file][i] & bald_input_types::symbol_flags::MERGE) as u64);
        if i >= l.files[scope.file].first_global {
            k.word(r.file_globals[scope.file][i - l.files[scope.file].first_global].index() as u64);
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
    if scope.needs.got {
        k.optional(l.got.offsets.get(&GotEntry::TlsLdIndex).copied());
    }
    for t in targets {
        target(&mut k, t);
        if scope.needs.got {
            for kind in [
                GotEntry::Addr as fn(_) -> _,
                GotEntry::TpOff,
                GotEntry::NegTpOff,
                GotEntry::TlsIndex,
                GotEntry::TlsDesc,
            ] {
                k.optional(l.got.offsets.get(&kind(t)).copied());
            }
        }
        if scope.needs.got && l.arch.is_ppc64() {
            k.optional(l.got.offsets.get(&GotEntry::DtpOff(t)).copied());
        }
        let slot = l.iplt.slots.get(&t).map(|s| s.index());
        k.optional(slot.map(|s| s as u64));
        if slot.is_some() {
            k.word(l.igot_addr);
        }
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
    unapplied(&mut k, l, scope);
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

pub fn unapplied(k: &mut Key, l: RelocationLayout<'_, '_>, scope: &Scope) {
    k.word(l.unapplied.is_some() as u64);
    if let Some(u) = l.unapplied {
        k.word(u.relr as u64);
        for site in u.abs64_sites[scope.file]
            .iter()
            .filter(|site| site.section() == scope.section.section())
        {
            k.word(site.relocation().index() as u64);
        }
        // Indices are u32. Terminate the run without scanning it twice.
        k.word(u64::MAX);
    }
}
