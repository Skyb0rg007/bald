//! Whether a function-unwind record can name a surviving output section.
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_input_types::{FileRef, InputSectionId, ObjectFile};
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, Resolution};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Policy<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub placements: &'a [&'link mut [Placement]],
    pub lld: bool,
    /// GNU keeps nonsection records but cannot build their binary-search table.
    pub omit_header: AtomicBool,
}

impl Policy<'_, '_> {
    #[inline]
    pub fn keep(
        &self,
        source: InputSectionId,
        obj: &ObjectFile<'_>,
        pc: Option<Rela>,
    ) -> Result<bool> {
        let Some(pc) = pc else {
            return Ok(self.nonsection(true));
        };
        // A partial link can leave a non-NONE relocation against symbol zero
        // for a duplicate COMDAT FDE. It owns no function in the final image.
        if pc.sym() == 0 {
            return Ok(false);
        }
        let symbol = pc.sym() as usize;
        if symbol >= obj.symbols.len() {
            return Err(bald_error::implementation::message(format!(
                "{}: .eh_frame relocation references bad symbol index {symbol}",
                obj.name
            )));
        }
        let target = if symbol < obj.first_global {
            obj.sym_real_section(symbol)
                .map(|section| (source.file(), section))
        } else {
            let global =
                self.resolution.file_globals[source.file().index()][symbol - obj.first_global];
            match self.resolution.globals[global.index()].def {
                Definition::Section(reference) => self.files[reference.file.index()]
                    .sym_real_section(reference.sym.index())
                    .map(|section| (reference.file, section)),
                _ => None,
            }
        };
        match target {
            Some((file, section)) => {
                Ok(self.placements[file.index()][section.index()].out_sec != DROPPED)
            }
            None => Ok(self.nonsection(false)),
        }
    }

    #[cold]
    fn nonsection(&self, omit_header: bool) -> bool {
        if self.lld {
            false
        } else {
            if omit_header {
                self.omit_header.store(true, Ordering::Relaxed);
            }
            true
        }
    }
}
