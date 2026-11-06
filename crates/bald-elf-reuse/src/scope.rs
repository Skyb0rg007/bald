//! The input/definition sections and output regions this object's relocation
//! stream can observe, including COMDAT twins and ELFv1 descriptors.
use bald_input_types::InputSectionId;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::Key;
use bald_resolve_types::{Definition, Resolution};
use std::collections::BTreeSet;
pub struct Scope {
    pub file: usize,
    pub section: InputSectionId,
    pub symbols: BTreeSet<usize>,
    pub sections: BTreeSet<InputSectionId>,
    pub outputs: BTreeSet<usize>,
    pub globals: BTreeSet<usize>,
    pub metadata: [u8; 16],
    pub needs: crate::needs::Needs,
}
impl Scope {
    pub fn new(l: RelocationLayout<'_, '_>, r: &Resolution<'_>, job: &Job) -> Option<Self> {
        let file = job.section.file().index();
        let object = l.files.get(file)?;
        let mut scope = Self {
            file,
            section: job.section,
            symbols: BTreeSet::new(),
            sections: BTreeSet::new(),
            outputs: BTreeSet::new(),
            globals: BTreeSet::new(),
            metadata: [0; 16],
            needs: crate::needs::Needs::default(),
        };
        scope.sections.insert(job.section);
        for rela in object.relas_for(job.section.section().index()).ok()? {
            // Relocations of unallocated sections keep unchecked symbol
            // indices; a bad one leaves the section to the full path.
            if rela.sym() as usize >= object.symbols.len() {
                return None;
            }
            scope.symbols.insert(rela.sym() as usize);
            scope.needs.include(l.arch, rela.rtype());
        }
        if let Some(flip) = l.x86_jump_flips.get(&job.section) {
            scope.symbols.insert((flip.target_info >> 32) as usize);
        }
        if l.arch == bald_elf_types::Arch::Sparc64
            && let Some(i) = object.symbols.iter().position(|s| object.sym_name(s) == b"__tls_get_addr")
        {
            scope.symbols.insert(i);
        }
        // PPC32 inline PLT arithmetic reads the object's .got2 placement.
        if let Some(i) = object.sections.iter().position(|s| scope.needs.got && object.section_name(s) == b".got2") {
            scope.sections.insert(InputSectionId::from_usize_unchecked(file, i));
        }
        for &symbol in &scope.symbols {
            if let Some(section) = object.sym_real_section(symbol) {
                scope.sections.insert(InputSectionId::from_usize_unchecked(file, section.index()));
            }
            if let Some(index) = symbol.checked_sub(object.first_global) {
                let global = *r.file_globals.get(file)?.get(index)?;
                scope.globals.insert(global.index());
                if let Definition::Section(def) = r.globals.get(global.index())?.def
                    && let Some(section) = l.files.get(def.file.index())?.sym_real_section(def.sym.index())
                {
                    scope.sections.insert(InputSectionId::new(def.file, section));
                }
            }
        }
        Some(scope)
    }
    /// Complete the general proof only after the caller rejects the simple
    /// relocation path, which does not consume metadata or output scopes.
    pub fn complete(&mut self, l: RelocationLayout<'_, '_>, r: &Resolution<'_>, job: &Job) -> Option<()> {
        let scope = self;
        let file = scope.file;
        let object = l.files.get(file)?;
        let mut special = Key::default();
        let mut ifunc_call_pending = l.arch.is_ppc64() && !l.iplt.keys.is_empty();
        let merge_layout = bald_output_apply_merge::MergeLayout::new(&l, job, object, r);
        let mut merge = bald_output_apply_merge::MergeState::<false>::new(job, object, &merge_layout);
        for rela in object.relas_for(job.section.section().index()).ok()? {
            for off in [rela.r_offset, l.deletions.remap(job.section, rela.r_offset)] {
                special.optional(l.veneer_route.get_at(job.addr.checked_add(off)?, || job.output.start() as u64 + off));
            }
            if l.deletions.section(job.section).is_some_and(|d| d.erased(rela.r_offset)) {
                continue;
            }
            crate::ppc64::bind_ifunc_call(
                &mut special,
                &mut ifunc_call_pending,
                rela.rtype(),
                || {
                    let symbol = rela.sym() as usize;
                    if symbol < object.first_global {
                        return Some(object.symbols.get(symbol)?.sym_type() == bald_elf_types::STT_GNU_IFUNC);
                    }
                    let global = *r.file_globals.get(file)?.get(symbol - object.first_global)?;
                    let flags = *l.global_flags.get(global.index())?;
                    Some(
                        flags & bald_reloc_scan::GF_IFUNC != 0
                            && !(flags & bald_reloc_scan::GF_INTERPOSABLE != 0
                                && l.dynamic.is_some_and(|d| d.plt_sec.is_some() && d.plt_map.contains_key(&global))),
                    )
                },
                || (l.iplt_addr, l.iplt.keys.len() as u64, l.igot_addr),
            )?;
            let (symbol, addend) = match l.x86_jump_flips.get(&job.section).filter(|f| f.offset == rela.r_offset) {
                Some(f) => ((f.target_info >> 32) as usize, f.target_addend),
                None => (rela.sym() as usize, rela.r_addend),
            };
            if *l.symbol_flags.get(file)?.get(symbol)? & bald_input_types::symbol_flags::MERGE != 0 {
                // The applier resolves S+A through one current fragment. Other
                // fragments may move without changing this transformation.
                special.word(rela.r_offset);
                // SAFETY: only this original immutable context reaches the
                // cache; the validated merge marker identifies a mapped symbol.
                special.word(unsafe { merge.resolve(job, object, &merge_layout, symbol, addend) }.ok()?);
            }
        }

        // Addended slots are interned independently of the ordinary GOT
        // offset vector. Record the exact slot this section will read.
        if l.arch.is_ppc64() && !l.lld && l.got.addends.is_some() {
            for rela in object.relas_for(job.section.section().index()).ok()? {
                if rela.r_addend == 0 {
                    continue;
                }
                let symbol = bald_input_types::InputSymbolId::new(
                    job.section.file(),
                    bald_input_types::SymbolId::from_u32(rela.sym()),
                );
                let target = bald_reloc::got_target(object, r, symbol).ok()?;
                let offset = match rela.rtype() {
                    bald_elf_ppc64::R_PPC64_GOT_DTPREL16_DS
                    | bald_elf_ppc64::R_PPC64_GOT_DTPREL16_LO_DS
                    | bald_elf_ppc64::R_PPC64_GOT_DTPREL16_HI
                    | bald_elf_ppc64::R_PPC64_GOT_DTPREL16_HA => l.got.dtpoff_offset(target, rela.r_addend).ok(),
                    bald_elf_ppc64::R_PPC64_GOT_TPREL16_DS
                    | bald_elf_ppc64::R_PPC64_GOT_TPREL16_LO_DS
                    | bald_elf_ppc64::R_PPC64_GOT_TPREL16_HI
                    | bald_elf_ppc64::R_PPC64_GOT_TPREL16_HA
                    | bald_elf_ppc64::R_PPC64_GOT_TPREL_PCREL34 => l.got.tpoff_offset(target, rela.r_addend).ok(),
                    _ => l.got.address_offset(target, rela.r_addend).ok(),
                };
                special.word(rela.r_offset);
                special.word(rela.rtype() as u64);
                special.optional(offset);
            }
        }

        if object.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0 {
            let twins = l.debug_twins.get_or_init(|| {
                bald_comdat_twins::index::TwinIndex::new(l.files, l.lld, |f, s| {
                    l.placements[f].get(s).is_none_or(|p| p.out_sec == bald_layout_placement::DROPPED)
                })
            });
            let own: Vec<_> = scope.sections.iter().copied().collect();
            for section in own {
                special.word(section.section().get() as u64);
                let twin = twins.get(&section);
                special.word(u64::from(twin.is_some()));
                if let Some(&twin) = twin {
                    special.word(twin.file().get() as u64);
                    special.word(twin.section().get() as u64);
                    scope.sections.insert(twin);
                }
            }
        }
        if l.arch == bald_elf_types::Arch::Ppc64V1 {
            let calls = bald_ppc64_calls::Calls::new(
                r,
                (l.values, l.symbol_flags),
                l.global_flags,
                l.shared,
                (!l.iplt.keys.is_empty()).then_some((l.iplt_addr, l.iplt.keys.len() as u64, l.igot_addr)),
                None,
                true,
            )
            .with_files(l.files);
            for rela in object.relas_for(job.section.section().index()).ok()? {
                if !matches!(
                    rela.rtype(),
                    bald_elf_ppc64::R_PPC64_REL24
                        | bald_elf_ppc64::R_PPC64_REL24_NOTOC
                        | bald_elf_ppc64::R_PPC64_REL24_P9NOTOC
                ) {
                    continue;
                }
                // Match the call planner's actual cross-object descriptor read.
                // Errors are deliberately re-evaluated by the current applier.
                special.optional(calls.code_address(file, object, rela.sym() as usize, rela.r_addend).ok()?);
            }
        }
        if l.arch.is_ppc64() {
            for (i, output) in l.outsecs.iter().enumerate() {
                if matches!(output.name.as_ref(), b".igot" | b".iplt") {
                    scope.outputs.insert(i);
                }
            }
        }
        for &section in &scope.sections {
            let placement = l.placements.get(section.file().index())?.get(section.section().index())?;
            if let Some(output) = placement.out_sec.output_section() {
                scope.outputs.insert(output.index());
            }
            if placement.out_sec == bald_layout_placement::MERGE_SEC {
                let map = placement.merge_map().index();
                scope.outputs.insert(l.merge.get(map)?.outsec.index());
            }
        }
        if let Some(output) = l.dynamic.and_then(|d| d.plt_sec).filter(|_| scope.needs.got) {
            scope.outputs.insert(output.index());
        }
        let mut metadata = Key::default();
        metadata.bytes(b"elf-object-dependencies-v4");
        metadata.bytes(&special.finish());
        metadata.word(file as u64);
        metadata.word(object.e_machine as u64);
        metadata.word(object.e_flags as u64);
        metadata.word(u64::from(object.elf32));
        metadata.word(u64::from(object.big_endian));
        for &index in &scope.symbols {
            let symbol = object.symbols.get(index)?;
            metadata.word(index as u64);
            metadata.bytes(object.sym_name(symbol));
            for word in [symbol.st_value, symbol.st_info as u64, symbol.st_other as u64, symbol.st_shndx as u64] {
                metadata.word(word);
            }
            metadata.optional(object.sym_real_section(index).map(|s| s.index() as u64));
        }
        for section in &scope.sections {
            let object = l.files.get(section.file().index())?;
            let index = section.section().index();
            metadata.word(section.file().get() as u64);
            metadata.word(section.section().get() as u64);
            let section = object.sections.get(index)?;
            metadata.bytes(object.section_name(section));
            for word in [section.sh_type as u64, section.sh_flags, section.sh_size, section.sh_addralign] {
                metadata.word(word);
            }
        }
        for &index in &scope.globals {
            if let Definition::Section(symbol) = r.globals.get(index)?.def {
                let object = l.files.get(symbol.file.index())?;
                let definition = object.symbols.get(symbol.sym.index())?;
                // The state proof binds the selected global's name and
                // coordinates. SIZE forms prove their selected size separately.
                metadata.word(definition.st_value);
                metadata.word(
                    u64::from(definition.st_info)
                        | (u64::from(definition.st_other) << 8)
                        | (u64::from(definition.st_shndx) << 16),
                );
                metadata.optional(object.sym_real_section(symbol.sym.index()).map(|s| s.index() as u64));
            }
        }
        scope.metadata = metadata.finish();
        Some(())
    }
}
