//! Proof of the bindings and object-address geometry consumed by a Mach-O atom.
use bald_macho_core::{Arch, Placement};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_reloc::RelocContext;
use bald_macho_reloc_target::{RelocTargetContext, own_reloc_target, reloc_target};
use bald_relink_reuse::Key;

pub fn key(
    c: &RelocContext<'_>,
    arch: Arch,
    oi: ObjectId,
    si: InputSectionId,
    p: Placement,
) -> Option<[u8; 16]> {
    let object = &c.objects[oi.index()];
    let sec = &object.sections[si.index()];
    let mut key = Key::default();
    key.bytes(b"macho-atom-v2");
    for (relocation, section, offset, writes) in
        c.thunks.dependencies(AtomId::new(oi, si), sec.relocs.len())
    {
        key.word(relocation as u64);
        key.word(c.out_secs[section.index()].addr + offset);
        key.word(writes as u64);
    }
    key.word(arch.cputype() as u64);
    key.bytes(object.section_bytes(sec));
    key.bytes(sec.segname.as_bytes());
    key.bytes(sec.sectname.as_bytes());
    key.word(sec.addr);
    key.word(sec.flags as u64);
    key.word(c.out_secs[p.out_sec.index()].addr + p.offset);
    // In-object addends can cross atom boundaries. Record every local address
    // interval and placement, including dropped atoms and literal-section types.
    for (i, s) in object.sections.iter().enumerate() {
        key.word(s.addr);
        key.word(s.size);
        key.word(s.flags as u64);
        let pl = c
            .placements
            .get(AtomId::new(oi, InputSectionId::from_usize_unchecked(i)));
        key.optional(pl.map(|p| c.out_secs[p.out_sec.index()].addr + p.offset));
    }
    let target = RelocTargetContext {
        out_secs: c.out_secs,
        placements: c.placements,
        objects: c.objects,
        object_names: c.object_names,
        globals: c.globals,
        demangle: c.demangle,
    };
    for &r in &sec.relocs {
        key.word(r.r_address as u64);
        key.word(r.r_info as u64);
        if arch == Arch::Arm64 && r.r_type() == bald_macho_types::ARM64_RELOC_ADDEND {
            continue;
        }
        key.optional(reloc_target(&target, oi, r).ok());
        key.optional(own_reloc_target(&target, oi, r).ok());
        if r.is_extern() {
            let id = SymbolId::from_raw(r.symbolnum());
            let sym = object.symbols.get(id.index())?;
            key.bytes(bytemuck::bytes_of(sym));
            key.bytes(object.sym_name(sym));
            let input = InputSymbolId::new(oi, id);
            let name = c.object_names.get(input);
            key.word(c.imports.names.contains(&name) as u64);
            for map in [
                &c.imports.stub,
                &c.imports.weak_stub,
                &c.imports.objc_stub,
                &c.imports.got,
                &c.imports.tlv,
                &c.imports.local_got,
            ] {
                key.optional(map.get(&name).copied());
            }
            key.optional(c.imports.local_got_symbol.get(&input).copied());
            key.optional(c.imports.tlv_symbol.get(&input).copied());
        }
    }
    Some(key.finish())
}
