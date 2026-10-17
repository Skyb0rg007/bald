//! Planned semantic dependencies for the complex ELF transformation families.
//! Object instruction/data bodies are supplied by the individual chunk key.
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
pub fn key(
    l: RelocationLayout<'_, '_>,
    r: &Resolution<'_>,
    scope: Option<&crate::scope::Scope>,
) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(b"elf-relocation-state-v2");
    if let Some(scope) = scope {
        k.bytes(&scope.metadata);
    }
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
    k.word(l.outsecs.len() as u64);
    for (index, s) in l
        .outsecs
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.is_none_or(|s| s.outputs.contains(index)))
    {
        k.word(index as u64);
        k.bytes(&s.name);
        for n in [
            s.addr,
            s.lma,
            s.offset,
            s.size,
            s.align,
            s.flags,
            s.sh_type as u64,
        ] {
            k.word(n);
        }
    }
    k.word(l.placements.len() as u64);
    for (file, places) in l.placements.iter().enumerate() {
        k.word(places.len() as u64);
        for (section, p) in places.iter().enumerate().filter(|(section, _)| {
            scope.is_none_or(|s| {
                s.sections
                    .contains(&bald_input_types::InputSectionId::from_usize_unchecked(
                        file, *section,
                    ))
            })
        }) {
            k.word(section as u64);
            k.bytes(format!("{:?}", p.out_sec).as_bytes());
            k.word(p.offset);
            let id = bald_input_types::InputSectionId::from_usize_unchecked(file, section);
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
    }
    k.word(l.values.len() as u64);
    for (_, values) in l
        .values
        .iter()
        .enumerate()
        .filter(|(file, _)| scope.is_none_or(|s| s.file == *file))
    {
        k.word(values.len() as u64);
        for value in *values {
            k.optional(value.get());
        }
    }
    k.word(l.merge_sym.len() as u64);
    for (_, merged) in l
        .merge_sym
        .iter()
        .enumerate()
        .filter(|(file, _)| scope.is_none_or(|s| s.file == *file))
    {
        k.word(merged.len() as u64);
        for &b in *merged {
            k.word(b as u64);
        }
    }
    k.word(l.merge.len() as u64);
    for (index, map) in l
        .merge
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.is_none_or(|s| s.merges.contains(index)))
    {
        k.word(index as u64);
        k.word(map.outsec.index() as u64);
        k.word(map.fragment_count() as u64);
        for f in map.fragments() {
            for n in [f.in_off as u64, f.out_off as u64, f.len as u64] {
                k.word(n);
            }
        }
    }
    k.word(l.got.size);
    k.word(l.got.word);
    k.word(l.got.entries.len() as u64);
    for &(entry, offset) in &l.got.entries {
        let (kind, t) = match entry {
            GotEntry::Addr(t) => (0, Some(t)),
            GotEntry::TpOff(t) => (1, Some(t)),
            GotEntry::NegTpOff(t) => (2, Some(t)),
            GotEntry::TlsIndex(t) => (3, Some(t)),
            GotEntry::TlsLdIndex => (4, None),
            GotEntry::TlsDesc(t) => (5, Some(t)),
        };
        k.word(kind);
        if let Some(t) = t {
            target(&mut k, t);
        }
        k.word(offset);
    }
    k.word(l.got_addr_off_global.len() as u64);
    for (index, off) in l
        .got_addr_off_global
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.is_none_or(|s| s.globals.contains(index)))
    {
        k.word(index as u64);
        k.optional(off.map(|o| o.get() as u64));
    }
    k.word(l.iplt.keys.len() as u64);
    for &t in &l.iplt.keys {
        target(&mut k, t);
    }
    k.word(l.iplt_resolvers.len() as u64);
    for &address in l.iplt_resolvers {
        k.word(address);
    }
    k.word(l.dynamic.is_some() as u64);
    if let Some(d) = l.dynamic {
        k.word(d.shared as u64);
        k.word(d.loader as u64);
        k.word(d.plt_header_size);
        k.word(d.plt_entry_size);
        k.optional(d.plt_sec.map(|s| s.index() as u64));
        for global in (0..r.globals.len()).filter(|id| scope.is_none_or(|s| s.globals.contains(id)))
        {
            let id = bald_input_types::GlobalId::from_usize_unchecked(global);
            k.word(d.preemptible.contains(&id) as u64);
            k.optional(d.plt_addr(l.outsecs, id));
        }
    }
    k.word(l.unapplied.is_some() as u64);
    if let Some(u) = l.unapplied {
        k.word(u.relr as u64);
        k.bytes(format!("{:?}", u.abs64_sites).as_bytes());
        k.bytes(format!("{:?}", u.glob_dat).as_bytes());
    }
    k.word(l.branch_routes.is_some() as u64);
    if let Some(routes) = l.branch_routes {
        k.bytes(format!("{:?}", routes.dependencies()).as_bytes());
    }
    k.bytes(format!("{:?}", l.veneer_route.dependencies()).as_bytes());
    k.word(l.dead_reloc.len() as u64);
    for (name, value) in l.dead_reloc {
        k.bytes(name.as_bytes());
        k.word(*value);
    }
    for (index, &flags) in l
        .global_flags
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.is_none_or(|s| s.globals.contains(index)))
    {
        k.word(index as u64);
        k.word(flags as u64);
    }
    k.word(r.globals.len() as u64);
    for (index, g) in r
        .globals
        .iter()
        .enumerate()
        .filter(|(index, _)| scope.is_none_or(|s| s.globals.contains(index)))
    {
        k.word(index as u64);
        k.bytes(g.name);
        k.bytes(format!("{:?}", g.def).as_bytes());
        k.optional(g.value.get());
    }
    k.word(r.file_globals.len() as u64);
    for (_, globals) in r
        .file_globals
        .iter()
        .enumerate()
        .filter(|(file, _)| scope.is_none_or(|s| s.file == *file))
    {
        k.word(globals.len() as u64);
        for g in globals.iter() {
            k.word(g.index() as u64);
        }
    }
    k.finish()
}
