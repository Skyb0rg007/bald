//! The input/definition sections and output regions this object's relocation
//! stream can observe. Nonallocated COMDAT twins retain the broad proof.
use bald_input_types::InputSectionId;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_relink_reuse::Key;
use bald_resolve_types::{Definition, Resolution};
use std::collections::BTreeSet;
pub struct Scope {
    pub file: usize,
    pub sections: BTreeSet<InputSectionId>,
    pub outputs: BTreeSet<usize>,
    pub merges: BTreeSet<usize>,
    pub globals: BTreeSet<usize>,
    pub metadata: [u8; 16],
}
impl Scope {
    pub fn new(l: RelocationLayout<'_, '_>, r: &Resolution<'_>, job: &Job) -> Option<Self> {
        let file = job.section.file().index();
        let object = l.files.get(file)?;
        let mut scope = Self {
            file,
            sections: BTreeSet::new(),
            outputs: BTreeSet::new(),
            merges: BTreeSet::new(),
            globals: BTreeSet::new(),
            metadata: [0; 16],
        };
        // Some architectures read an auxiliary section, e.g. PPC32 .got2,
        // and SPARC TLS sequences read a symbol not named by their relocation.
        // Retain this object's complete symbol/placement dependency set.
        for section in 0..object.sections.len() {
            scope
                .sections
                .insert(InputSectionId::from_usize_unchecked(file, section));
        }
        for global in l
            .files
            .get(file)
            .and_then(|_| r.file_globals.get(file))?
            .iter()
        {
            scope.globals.insert(global.index());
            if let Definition::Section(symbol) = r.globals.get(global.index())?.def
                && let Some(section) = l
                    .files
                    .get(symbol.file.index())?
                    .sym_real_section(symbol.sym.index())
            {
                scope
                    .sections
                    .insert(InputSectionId::new(symbol.file, section));
            }
        }
        for &section in &scope.sections {
            let placement = l
                .placements
                .get(section.file().index())?
                .get(section.section().index())?;
            if let Some(output) = placement.out_sec.output_section() {
                scope.outputs.insert(output.index());
            }
            if placement.out_sec == bald_layout_placement::MERGE_SEC {
                let map = placement.merge_map().index();
                scope.merges.insert(map);
                scope.outputs.insert(l.merge.get(map)?.outsec.index());
            }
        }
        if let Some(output) = l.dynamic.and_then(|d| d.plt_sec) {
            scope.outputs.insert(output.index());
        }
        let mut metadata = Key::default();
        metadata.bytes(b"elf-object-dependencies-v1");
        metadata.word(file as u64);
        metadata.word(object.e_machine as u64);
        metadata.word(object.e_flags as u64);
        metadata.word(u64::from(object.elf32));
        metadata.word(u64::from(object.big_endian));
        metadata.bytes(bytemuck::cast_slice(object.symbols));
        metadata.bytes(object.strtab);
        metadata.bytes(bytemuck::cast_slice(object.sections));
        metadata.bytes(object.shstrtab);
        for symbol in 0..object.symbols.len() {
            metadata.optional(object.sym_real_section(symbol).map(|s| s.index() as u64));
        }
        for section in &scope.sections {
            let object = l.files.get(section.file().index())?;
            let index = section.section().index();
            metadata.word(section.file().get() as u64);
            metadata.word(section.section().get() as u64);
            metadata.bytes(bytemuck::bytes_of(object.sections.get(index)?));
            // Only ELFv1 descriptors can read another section's content;
            // that architecture retains the broad dependency proof.
        }
        for &index in &scope.globals {
            if let Definition::Section(symbol) = r.globals.get(index)?.def {
                let object = l.files.get(symbol.file.index())?;
                metadata.bytes(bytemuck::bytes_of(object.symbols.get(symbol.sym.index())?));
                metadata.optional(
                    object
                        .sym_real_section(symbol.sym.index())
                        .map(|s| s.index() as u64),
                );
            }
        }
        metadata.word(u64::from(l.deletions.is_empty()));
        scope.metadata = metadata.finish();
        Some(scope)
    }
}
