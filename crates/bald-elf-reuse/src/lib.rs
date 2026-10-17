//! Binding proofs for structural ELF relocation reuse.
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_input_types::FileRef;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::{Key, Session};
use bald_resolve_types::Resolution;
use std::sync::{Arc, OnceLock};
mod scope;
mod state;

pub struct Reuse {
    pub session: Arc<Session>,
    world: [u8; 16],
    planned: OnceLock<[u8; 16]>,
    config: u64,
}
impl Reuse {
    pub fn open(
        cache: bald_input_cache_state::CacheRead<'_>,
        files: &[FileRef<'_>],
    ) -> Option<Self> {
        let session = Session::open_derived(cache, "elf")?;
        let identity = bald_input_cache_state::args_identity(cache)?;
        let config = if identity.churn_args_hash() != 0 {
            identity.churn_args_hash()
        } else {
            identity.rename_args_hash()
        };
        let mut world = Key::default();
        world.bytes(b"elf-replanned-metadata-v2");
        world.word(bald_input_cache_state::args_identity(cache)?.args_hash());
        // Includes scripts, version lists and option files, not just objects.
        let mut recorded = cache.recorded_inputs();
        recorded.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.data.cmp(b.data)));
        world.word(recorded.len() as u64);
        for input in recorded {
            world.bytes(input.path.as_bytes());
            // Selected object metadata is proved below. Archive/body bytes
            // are no longer a dependency of every unrelated transformation.
            if !input.data.starts_with(b"\x7fELF")
                && !input.data.starts_with(b"!<arch>\n")
                && !input.data.starts_with(b"!<thin>\n")
            {
                world.bytes(input.data);
            }
        }
        world.bytes(b"selected-object-metadata");
        world.word(files.len() as u64);
        for file in files {
            world.bytes(file.name.as_bytes());
            world.bytes(bytemuck::cast_slice(file.symbols));
            world.bytes(file.strtab);
            for symbol in 0..file.symbols.len() {
                world.optional(file.sym_real_section(symbol).map(|s| s.index() as u64));
            }
            world.bytes(bytemuck::cast_slice(file.sections));
            for (index, section) in file.sections.iter().enumerate() {
                if section.sh_flags & bald_elf_types::SHF_MERGE != 0
                    || file.section_name(section) == b".opd"
                {
                    world.bytes(file.section_bytes(index).ok()?);
                }
                // PPC64 ELFv1 descriptor reads can consume another section's
                // relocations. Other relocation streams belong to their chunk.
                if file.section_name(section) == b".opd" {
                    world.bytes(bytemuck::cast_slice(file.relas_for(index).ok()?));
                }
            }
        }
        Some(Self {
            session,
            world: world.finish(),
            config,
            planned: OnceLock::new(),
        })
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
        let mut key = Key::default();
        key.bytes(b"elf-section-transform-v2");
        key.word(layout.arch as u64);
        key.bytes(source);
        key.bytes(relaxed);
        key.word(self.config);
        key.word(job.output.len() as u64);
        key.bytes(object.section_name(header));
        key.bytes(&layout.outsecs[placement.out_sec.output_index()].name);
        let relas = object.relas_for(section).ok()?;
        key.bytes(bytemuck::cast_slice(relas));
        if relas.is_empty() {
            return Some(key.finish());
        }
        key.word(job.addr);
        // These architectures consume section-local bytes and explicit symbol,
        // GOT, TLS and dynamic bindings. Merge fragments and instruction-deletion
        // streams retain the broader proof until modelled independently.
        let simple = matches!(layout.arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be)
            && layout.iplt.keys.is_empty()
            && layout.branch_routes.is_none()
            && layout.deletions.is_empty()
            && !layout.x86_jump_flips.contains_key(&job.section)
            && header.sh_flags & SHF_ALLOC != 0
            && relas
                .iter()
                .all(|r| layout.merge_sym[file].get(r.sym() as usize) == Some(&false));
        key.word(u64::from(simple));
        if !simple {
            if header.sh_flags & SHF_ALLOC != 0
                && layout.arch != Arch::Ppc64V1
                && let Some(scope) = scope::Scope::new(layout, resolution, job)
            {
                key.word(1);
                key.bytes(&state::key(layout, resolution, Some(&scope)));
            } else {
                key.word(0);
                key.bytes(&self.world);
                key.bytes(
                    self.planned
                        .get_or_init(|| state::key(layout, resolution, None)),
                );
            }
            return Some(key.finish());
        }
        key.word(header.sh_flags);
        for word in [
            layout.got_addr,
            layout.got_base,
            layout.tp_addr,
            layout.tls_vaddr,
            layout.shared as u64,
            layout.pie as u64,
            layout.x86_relax as u64,
            layout.x86_call_nop.byte as u64,
            layout.x86_call_nop.suffix as u64,
            layout.unapplied.is_some() as u64,
        ] {
            key.word(word);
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
            key.optional(layout.values[file].get(symbol)?.get());
            let sym = object.symbols.get(symbol)?;
            let target = bald_input_types::InputSymbolId::new(
                job.section.file(),
                bald_input_types::SymbolId::from_u32(r.sym()),
            );
            let got = bald_reloc::got_target(object, resolution, target).ok();
            for kind in [
                bald_layout_types::GotEntry::Addr as fn(_) -> _,
                bald_layout_types::GotEntry::TpOff,
                bald_layout_types::GotEntry::TlsIndex,
                bald_layout_types::GotEntry::TlsDesc,
            ] {
                key.optional(got.and_then(|target| layout.got.offsets.get(&kind(target)).copied()));
            }
            key.optional(
                layout
                    .got
                    .offsets
                    .get(&bald_layout_types::GotEntry::TlsLdIndex)
                    .copied(),
            );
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
                key.bytes(format!("{:?}", placement.out_sec).as_bytes());
                key.word(placement.offset);
            }
            key.word(u64::from(sym.st_info));
            key.word(u64::from(sym.st_other));
            key.word(sym.st_size);
            key.word(u64::from(sym.st_shndx));
            key.word(sym.st_value);
            if symbol >= object.first_global {
                let global = resolution.file_globals[file].get(symbol - object.first_global)?;
                key.word(u64::from(*layout.global_flags.get(global.index())?));
                key.bytes(format!("{:?}", resolution.globals.get(global.index())?.def).as_bytes());
                key.optional(
                    layout
                        .got_addr_off_global
                        .get(global.index())?
                        .map(|o| o.get() as u64),
                );
                if let Some(d) = layout.dynamic {
                    key.word(d.preemptible.contains(global) as u64);
                    key.optional(d.plt_addr(layout.outsecs, *global));
                }
            }
        }
        Some(key.finish())
    }
}
