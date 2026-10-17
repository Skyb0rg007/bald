//! Binding proofs for structural ELF relocation reuse.
use bald_elf_types::{
    Arch, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32, SHF_ALLOC,
};
use bald_input_types::FileRef;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::{Key, Session};
use bald_resolve_types::Resolution;
use std::sync::Arc;

pub struct Reuse {
    pub session: Arc<Session>,
    world: [u8; 16],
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
        world.bytes(b"elf-replanned-universe-v1");
        world.word(bald_input_cache_state::args_identity(cache)?.args_hash());
        // Includes scripts, version lists and option files, not just objects.
        for input in cache.recorded_inputs() {
            world.bytes(input.path.as_bytes());
            world.bytes(input.data);
        }
        for file in files {
            world.bytes(file.name.as_bytes());
            world.bytes(file.data);
        }
        Some(Self {
            session,
            world: world.finish(),
            config,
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
        key.bytes(b"elf-section-transform-v1");
        key.word(layout.arch as u64);
        key.bytes(source);
        key.bytes(relaxed);
        key.word(self.config);
        key.word(job.output.len() as u64);
        key.bytes(object.section_name(header));
        key.bytes(&layout.outsecs[placement.out_sec.output_index()].name);
        let relas = object.relas_for(section).ok()?;
        if relas.is_empty() {
            return Some(key.finish());
        }
        key.word(job.addr);
        // Ordinary static x86 references have only their place, symbol value,
        // addend and type as dependencies. Complex relaxations bind the whole
        // current source/argument universe until their dependency model narrows.
        let simple = layout.arch == Arch::X86_64
            && layout.dynamic.is_none()
            && layout.iplt.keys.is_empty()
            && layout.branch_routes.is_none()
            && layout.deletions.is_empty()
            && !layout.x86_jump_flips.contains_key(&job.section)
            && header.sh_flags & SHF_ALLOC != 0
            && relas.iter().all(|r| {
                layout.merge_sym[file].get(r.sym() as usize) == Some(&false)
                    && matches!(
                        r.rtype(),
                        R_X86_64_NONE
                            | R_X86_64_64
                            | R_X86_64_32
                            | R_X86_64_32S
                            | R_X86_64_PC32
                            | R_X86_64_PC64
                            | R_X86_64_PLT32
                    )
            });
        key.word(u64::from(simple));
        if !simple {
            key.bytes(&self.world);
            return Some(key.finish());
        }
        for r in relas {
            key.word(r.r_offset);
            key.word(r.r_info);
            key.word(r.r_addend as u64);
            let symbol = r.sym() as usize;
            key.optional(layout.values[file].get(symbol)?.get());
            let sym = object.symbols.get(symbol)?;
            key.word(u64::from(sym.st_info));
            key.word(u64::from(sym.st_other));
            key.word(sym.st_size);
            key.word(u64::from(sym.st_shndx));
            key.word(sym.st_value);
            if symbol >= object.first_global {
                let global = resolution.file_globals[file].get(symbol - object.first_global)?;
                key.word(u64::from(*layout.global_flags.get(global.index())?));
            }
        }
        Some(key.finish())
    }
}
