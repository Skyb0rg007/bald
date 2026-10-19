//! Proof of the bindings and object-address geometry consumed by a Mach-O atom.
use bald_macho_core::{Arch, ImportRef, Placement, import_ref_kind, is_tlvp_reloc};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_reloc::RelocContext;
use bald_macho_reloc_target::{RelocTargetContext, own_reloc_target, reloc_target};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_GOT_LOAD_PAGEOFF12,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED, RelocationInfo, X86_64_RELOC_BRANCH,
    X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1,
    X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV,
    X86_64_RELOC_UNSIGNED,
};
use bald_relink_reuse::{Key, Session};

pub struct Proof([u8; 16]);

pub fn proof(
    c: &RelocContext<'_>,
    arch: Arch,
    oi: ObjectId,
    si: InputSectionId,
    p: Placement,
) -> Option<Proof> {
    let object = &c.objects[oi.index()];
    let sec = &object.sections[si.index()];
    let mut key = Key::default();
    // Stop at the first site-dependent relocation, retaining the existing
    // header and key order for the common PC-relative case.
    let site_dependent = sec.relocs.iter().any(|&r| uses_output_site(arch, r));
    key.bytes(if site_dependent {
        b"macho-atom-v9"
    } else {
        b"macho-atom-v10"
    });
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
    key.word(sec.flags as u64);
    if site_dependent {
        key.word(c.out_secs[p.out_sec.index()].addr + p.offset);
    }
    let target = RelocTargetContext {
        out_secs: c.out_secs,
        placements: c.placements,
        objects: c.objects,
        object_names: c.object_names,
        globals: c.globals,
        demangle: c.demangle,
    };
    let mut source_address_recorded = false;
    for (index, &r) in sec.relocs.iter().enumerate() {
        key.word(r.r_address as u64);
        if arch == Arch::Arm64 && r.r_type() == bald_macho_types::ARM64_RELOC_ADDEND {
            key.word(u64::from(r.r_info));
            continue;
        }
        // External symbol numbers are coordinates for the lookups below.
        // Section ordinals and ADDEND payloads retain their actual meaning.
        key.word(u64::from(if r.is_extern() {
            r.r_info & 0xff00_0000
        } else {
            r.r_info
        }));
        // Page-offset fields consume only the low address bits, whether
        // supplied by a definition or an import/GOT/TLV slot. Membership and
        // the recorded symbol-plus lookup results still prove control flow.
        let mask = if arch == Arch::Arm64
            && matches!(
                r.r_type(),
                ARM64_RELOC_PAGEOFF12
                    | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                    | ARM64_RELOC_TLVP_LOAD_PAGEOFF12
            ) {
            0xfff
        } else {
            u64::MAX
        };
        let address = |value: u64| value & mask;
        key.optional(reloc_target(&target, oi, r).ok().map(address));
        key.optional(own_reloc_target(&target, oi, r).ok().map(address));
        if !r.is_extern() {
            // Only x86 section-relative PC fields reconstruct their input PC.
            // ARM64 and external-symbol fields do not read the source address.
            if !source_address_recorded
                && arch == Arch::X86_64
                && matches!(
                    r.r_type(),
                    X86_64_RELOC_BRANCH
                        | X86_64_RELOC_GOT
                        | X86_64_RELOC_GOT_LOAD
                        | X86_64_RELOC_SIGNED
                        | X86_64_RELOC_SIGNED_1
                        | X86_64_RELOC_SIGNED_2
                        | X86_64_RELOC_SIGNED_4
                        | X86_64_RELOC_TLV
                )
            {
                key.word(sec.addr);
                source_address_recorded = true;
            }
            let section = object
                .sections
                .get(InputSectionId::from_macho_ordinal(r.symbolnum())?.index())?;
            // Section-based arithmetic and literal bounds read this interval.
            key.word(section.addr);
            key.word(section.size);
            key.word(section.flags as u64);
        }
        if r.is_extern() {
            let id = SymbolId::from_raw(r.symbolnum());
            let sym = object.symbols.get(id.index())?;
            key.word(u64::from(sym.is_defined_sect()));
            key.word(u64::from(sym.is_ext()));
            key.word(u64::from(sym.is_weak_def()));
            if sym.is_defined_sect()
                && (!sym.is_ext() || (arch == Arch::Arm64 && !sym.is_weak_def()))
                && (arch == Arch::Arm64 || x86_symbol_displacement(&sec.relocs, index))
            {
                // symbol_plus looks up the input coordinate after adding an
                // explicit or implicit addend; retain that query's origin.
                key.word(sym.n_value);
                // Whether the lookup stays in the symbol's own atom.
                let section = &object.sections[object.sym_sect[id.index()].index()];
                key.word(section.addr);
                key.word(section.size);
                key.word(u64::from(section.flags));
            }
            key.bytes(object.sym_name(sym));
            let input = InputSymbolId::new(oi, id);
            let name = c.object_names.get(input);
            key.word(c.imports.names.contains(&name) as u64);
            match import_ref_kind(arch, r.r_type()) {
                Some(ImportRef::Call) => {
                    for map in [&c.imports.stub, &c.imports.weak_stub, &c.imports.objc_stub] {
                        key.optional(map.get(&name).copied().map(address));
                    }
                }
                Some(ImportRef::Got) => {
                    for map in [&c.imports.got, &c.imports.local_got] {
                        key.optional(map.get(&name).copied().map(address));
                    }
                    key.optional(c.imports.local_got_symbol.get(&input).copied().map(address));
                }
                None if is_tlvp_reloc(arch, r.r_type()) => {
                    key.optional(c.imports.tlv.get(&name).copied().map(address));
                    key.optional(c.imports.tlv_symbol.get(&input).copied().map(address));
                }
                None => {}
            }
        }
    }
    Some(Proof(key.finish()))
}

/// Subtractor pairs and indirection slots never use symbol_plus. In
/// particular, do not enlarge the proof of every x86 FDE for this lookup.
#[inline]
fn x86_symbol_displacement(relocs: &[RelocationInfo], index: usize) -> bool {
    match relocs[index].r_type() {
        X86_64_RELOC_UNSIGNED => {
            index == 0 || relocs[index - 1].r_type() != X86_64_RELOC_SUBTRACTOR
        }
        X86_64_RELOC_SIGNED
        | X86_64_RELOC_SIGNED_1
        | X86_64_RELOC_SIGNED_2
        | X86_64_RELOC_SIGNED_4
        | X86_64_RELOC_BRANCH => true,
        _ => false,
    }
}

impl Proof {
    fn resolved_key(&self, c: &RelocContext<'_>, queries: &[(ObjectId, u64)]) -> [u8; 16] {
        let mut key = Key::default();
        key.bytes(b"macho-lookup-results-v1");
        key.bytes(&self.0);
        for &(object, address) in queries {
            key.word(object.index() as u64);
            key.word(address);
            key.optional(
                c.sections
                    .addr_in_object(c.out_secs, c.placements, object, address),
            );
        }
        key.finish()
    }
    /// Revalidate the exact lookups made by the previous transform. Matching
    /// earlier reads also proves subsequent, possibly overlapping-field reads.
    pub fn key(&self, session: &Session, c: &RelocContext<'_>) -> Option<[u8; 16]> {
        let bytes = session.probe(self.0)?;
        let (&version, records) = bytes.split_first()?;
        if version != 1 || records.len() % 16 != 0 {
            return None;
        }
        let queries = records
            .as_chunks::<16>()
            .0
            .iter()
            .map(|record| {
                let object =
                    usize::try_from(u64::from_le_bytes(record[..8].try_into().ok()?)).ok()?;
                if object >= c.objects.len() {
                    return None;
                }
                Some((
                    ObjectId::from_usize_unchecked(object),
                    u64::from_le_bytes(record[8..].try_into().ok()?),
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        session.record(self.0, &bytes);
        Some(self.resolved_key(c, &queries))
    }
    pub fn record(
        &self,
        session: &Session,
        c: &RelocContext<'_>,
        queries: &[(ObjectId, u64)],
        output: &[u8],
        ranges: &[std::ops::Range<usize>],
    ) {
        let mut index = vec![1];
        for &(object, address) in queries {
            index.extend_from_slice(&(object.index() as u64).to_le_bytes());
            index.extend_from_slice(&address.to_le_bytes());
        }
        session.record_ranges(self.resolved_key(c, queries), output, ranges);
        session.record(self.0, &index);
    }
}

// These forms consume target values or target differences. The applier may
// mention P in diagnostics, but only successful transforms enter the cache.
// Unknown encodings retain the site and their existing diagnostic path.
fn uses_output_site(arch: Arch, r: RelocationInfo) -> bool {
    match arch {
        Arch::X86_64 => !matches!(r.r_type(), X86_64_RELOC_UNSIGNED | X86_64_RELOC_SUBTRACTOR),
        Arch::Arm64 => match r.r_type() {
            ARM64_RELOC_UNSIGNED
            | ARM64_RELOC_SUBTRACTOR
            | ARM64_RELOC_ADDEND
            | ARM64_RELOC_AUTHENTICATED_POINTER
            | ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => false,
            ARM64_RELOC_POINTER_TO_GOT => r.pcrel(),
            _ => true,
        },
    }
}
