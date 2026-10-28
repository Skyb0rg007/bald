//! Binding proofs for structural ELF relocation reuse.
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_input_types::FileRef;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::{Key, Session};
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;
use std::sync::Arc;
mod branches;
mod cheap;
mod needs;
mod scope;
pub mod slots;
mod state;

pub struct Reuse {
    pub session: Arc<Session>,
}
impl Reuse {
    pub fn open(
        cache: bald_input_cache_state::CacheRead<'_>,
        files: &[FileRef<'_>],
    ) -> Option<Self> {
        let session = Session::open_derived(cache, "elf")?;
        let _ = files;
        Some(Self { session })
    }
    pub fn replay(
        &self,
        job: &Job,
        key: [u8; 16],
        destination: &mut [u8],
        layout: RelocationLayout<'_, '_>,
        relocated: bool,
    ) -> bool {
        let hit = self.session.reuse(key, destination, relocated);
        if relocated {
            let header =
                &layout.files[job.section.file().index()].sections[job.section.section().index()];
            let phase = if header.sh_flags & SHF_ALLOC == 0 {
                "elf-debug-relocations"
            } else if layout.arch == Arch::Ppc64V1 {
                "elf-v1-relocations"
            } else {
                "elf-relocations"
            };
            self.session
                .account_plans(phase, usize::from(hit), usize::from(!hit));
        }
        hit
    }
    pub fn record(
        &self,
        _job: &Job,
        key: [u8; 16],
        bytes: &[u8],
        _layout: RelocationLayout<'_, '_>,
    ) {
        self.session.record(key, bytes);
    }
    pub fn key(
        &self,
        job: &Job,
        source: &[u8],
        relaxed: &[u8],
        layout: RelocationLayout<'_, '_>,
        resolution: &Resolution<'_>,
    ) -> Option<[u8; 16]> {
        let file = job.section.file().index();
        let object = layout.files.get(file)?;
        let section = job.section.section().index();
        let header = &object.sections[section];
        let placement = layout.placements[file][section];
        let relas = object.relas_for(section).ok()?;
        let output_name: &[u8] = &layout.outsecs[placement.out_sec.output_index()].name;
        // Replaying a plain copy adds hashing, lookup and retained-payload IO
        // without avoiding any transformation. Keep legacy array conversions,
        // which can still do work even without relocations.
        if relas.is_empty() && !matches!(output_name, b".init_array" | b".fini_array") {
            return None;
        }
        // Copying the current source and applying the relocations costs less
        // than proving, looking up and publishing their cached values.
        if cheap::direct(job, layout) {
            return None;
        }
        let mut key = Key::default();
        key.bytes(b"elf-section-transform-v7");
        key.word(layout.arch as u64);
        let options = bald_output_apply_types::options::RelocationOptions::of(layout);
        for word in options.words() {
            key.word(word);
        }
        for (name, value) in options.dead_reloc {
            key.bytes(name.as_bytes());
            key.word(*value);
        }
        key.byte_pair(source, relaxed);
        key.word(job.output.len() as u64);
        key.bytes(object.section_name(header));
        key.bytes(output_name);
        match *relas {
            Relocations::Full(rows) => key.bytes(bytemuck::cast_slice(rows)),
            Relocations::Compact(_) => {
                // The cache proof still hashes the original full ELF records.
                let rows = relas.to_vec();
                key.bytes(bytemuck::cast_slice(&rows));
            }
        }
        if let Some(auth) = &layout.got.auth {
            for (index, relocation) in relas.iter().enumerate() {
                if relocation.rtype() == 580 {
                    let source = bald_got_types::auth::AuthSite::Absolute(
                        job.section.file(),
                        bald_input_types::SectionRelocationId::from_usize_unchecked(section, index),
                    );
                    key.bytes(b"pauth-source-plan-v1");
                    key.word(index as u64);
                    key.optional(auth.unsigned.get(&source).copied());
                    key.optional(
                        auth.packing
                            .as_ref()
                            .and_then(|plan| plan.addends.get(&source).map(|&value| value as u64)),
                    );
                }
            }
        }
        if relas.is_empty() {
            return Some(key.finish());
        }
        key.word(job.addr);
        for rela in relas {
            if bald_reloc::size_site(layout.arch, rela.rtype()) {
                // SIZE consumes the selected definition's size, including a
                // definition in another object, archive member or common pool.
                key.word(bald_reloc::symbol_size(
                    layout.files,
                    object,
                    resolution,
                    bald_input_types::InputSymbolId::new(
                        job.section.file(),
                        bald_input_types::SymbolId::from_u32(rela.sym()),
                    ),
                    Some(layout.deletions),
                ));
            }
        }
        key.bytes(&branches::key(layout, resolution, job)?);
        // These architectures consume section-local bytes and explicit symbol,
        // GOT, TLS and dynamic bindings. Merge fragments and instruction-deletion
        // streams use the scoped section and placement proof below.
        let mut scope = scope::Scope::new(layout, resolution, job)?;
        let simple = matches!(layout.arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be)
            && scope
                .sections
                .iter()
                .all(|&id| layout.deletions.section(id).is_none())
            && scope.symbols.iter().all(|&symbol| {
                let target = bald_input_types::InputSymbolId::new(
                    job.section.file(),
                    bald_input_types::SymbolId::from_usize_unchecked(symbol),
                );
                bald_reloc::got_target(object, resolution, target)
                    .ok()
                    .is_none_or(|t| !layout.iplt.slots.contains_key(&t))
            })
            && !layout.x86_jump_flips.contains_key(&job.section)
            && header.sh_flags & SHF_ALLOC != 0
            && relas.iter().all(|r| {
                layout.symbol_flags[file]
                    .get(r.sym() as usize)
                    .is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE == 0)
            });
        key.word(u64::from(simple));
        if !simple {
            scope.complete(layout, resolution, job)?;
            key.bytes(&state::key(layout, resolution, &scope));
            return Some(key.finish());
        }
        key.word(header.sh_flags);
        state::unapplied(&mut key, layout, &scope);
        if scope.needs.got {
            key.word(layout.got_addr);
            key.word(layout.got_base);
        }
        if scope.needs.tls {
            key.word(layout.tp_addr);
            key.word(layout.tls_vaddr);
        }
        key.word(layout.dynamic.is_some() as u64);
        if let Some(d) = layout.dynamic {
            key.word(d.shared as u64);
            key.word(d.loader as u64);
        }
        for r in relas {
            key.word(r.r_offset);
            key.word(r.r_info);
            key.word(r.r_addend as u64);
            let symbol = r.sym() as usize;
            key.optional(
                layout.values[file]
                    .get(symbol)?
                    .get(layout.symbol_flags[file][symbol]),
            );
            let sym = object.symbols.get(symbol)?;
            let target = bald_input_types::InputSymbolId::new(
                job.section.file(),
                bald_input_types::SymbolId::from_u32(r.sym()),
            );
            let got = bald_reloc::got_target(object, resolution, target).ok();
            if scope.needs.got {
                for kind in slots::per_target(layout.arch) {
                    key.optional(
                        got.and_then(|target| layout.got.offsets.get(&kind(target)).copied()),
                    );
                }
                key.optional(
                    layout
                        .got
                        .offsets
                        .get(&bald_got_types::GotEntry::TlsLdIndex)
                        .copied(),
                );
            }
            let place = job.addr.checked_add(r.r_offset)?;
            key.optional(
                layout
                    .veneer_route
                    .get_at(place, || job.output.start() as u64 + r.r_offset),
            );
            let real = object.sym_real_section(symbol);
            key.optional(real.map(|s| s.index() as u64));
            if let Some(real) = real {
                let placement = layout.placements[file].get(real.index())?;
                key.hashed(&placement.out_sec);
                key.word(placement.offset);
            }
            key.word(u64::from(sym.st_info));
            key.word(u64::from(sym.st_other));
            key.word(u64::from(sym.st_shndx));
            key.word(sym.st_value);
            if symbol >= object.first_global {
                let global = resolution.file_globals[file].get(symbol - object.first_global)?;
                key.word(u64::from(*layout.global_flags.get(global.index())?));
                key.hashed(&resolution.globals.get(global.index())?.def);
                if scope.needs.got {
                    key.optional(
                        layout
                            .got_addr_off_global
                            .get(global.index())?
                            .map(|o| o.get() as u64),
                    );
                }
                if let Some(d) = layout.dynamic {
                    key.word(d.preemptible.contains(global) as u64);
                    key.optional(d.plt_addr(layout.outsecs, *global));
                }
            }
        }
        Some(key.finish())
    }
}
