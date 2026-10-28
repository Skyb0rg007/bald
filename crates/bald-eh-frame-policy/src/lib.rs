//! Whether a function-unwind record can name a surviving output section.
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::Arch;
use bald_got_types::GotTarget;
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SymbolId};
pub mod header;
pub mod relocation;
pub mod rewrite;
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, Resolution};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Policy<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub placements: &'a [&'link mut [Placement]],
    pub lld: bool,
    pub header: bool,
    pub header_check: AtomicBool,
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
        (probe, bytes, encoding): (&mut header::Probe, &[u8], u8),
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
                .map(|section| (source.file(), section, obj.symbols[symbol].st_value))
        } else {
            let global =
                self.resolution.file_globals[source.file().index()][symbol - obj.first_global];
            match self.resolution.globals[global.index()].def {
                Definition::Section(reference) => self.files[reference.file.index()]
                    .sym_real_section(reference.sym.index())
                    .map(|section| {
                        (
                            reference.file,
                            section,
                            self.files[reference.file.index()].symbols[reference.sym.index()]
                                .st_value,
                        )
                    }),
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            }
        };
        match target {
            Some((file, section, value)) => {
                if !self.lld && obj.symbols[symbol].is_undef() {
                    self.omit_header.store(true, Ordering::Relaxed);
                }
                if self.header && self.placements[file.index()][section.index()].out_sec != DROPPED
                {
                    let range = header::range(
                        bytes,
                        encoding,
                        usize::from(obj.elf32) * 4 + usize::from(!obj.elf32) * 8,
                        obj.big_endian,
                    );
                    if file != source.file()
                        || probe.suspect(
                            section.get(),
                            value.wrapping_add_signed(pc.r_addend),
                            range,
                        )
                    {
                        self.header_check.store(true, Ordering::Relaxed);
                    }
                }
                Ok(self.placements[file.index()][section.index()].out_sec != DROPPED)
            }
            None => {
                if !self.lld && obj.symbols[symbol].is_undef() {
                    self.omit_header.store(true, Ordering::Relaxed);
                }
                if self.header {
                    self.header_check.store(true, Ordering::Relaxed);
                }
                Ok(self.nonsection(false))
            }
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

/// Refuse an absolute field naming local symbol `si` of a section, which
/// moves with a PIC image, as lld does.
#[cold]
#[inline(never)]
pub fn absolute_in_pic(arch: Arch, obj: &ObjectFile<'_>, rtype: u32, si: usize) -> Result<()> {
    let symbol = &obj.symbols[si];
    if symbol.is_abs() || symbol.is_undef() {
        return Ok(());
    }
    Err(bald_error::unsupported(format!(
        "{}: {} against `{}` cannot be used in a position-independent output; recompile \
         with -fPIC",
        obj.name,
        bald_elf_reloc_names::rtype_name(arch, rtype),
        obj.sym_display_name(si),
    )))
}

pub fn resolve_target<'link>(
    file: FileId,
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    sym_idx: u32,
) -> Result<GotTarget> {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return Err(bald_error::implementation::message(format!(
            "relocation references bad symbol index {i}"
        )));
    }
    if i >= obj.first_global {
        Ok(GotTarget::global(
            resolution.file_globals[file.index()][i - obj.first_global],
        ))
    } else {
        Ok(GotTarget::local(file, SymbolId::from_u32(sym_idx)))
    }
}

/// A field out of its relocation's reach: a user-facing range error naming
/// where it is, as GNU ld's "relocation truncated to fit" does.
#[cold]
#[inline(never)]
pub fn range_error(arch: Arch, obj: &ObjectFile<'_>, rela: &Rela, si: usize) -> anyhow::Error {
    let target = format!("`{}`", obj.sym_display_name(si));
    bald_error::message(
        bald_error::ErrorKind::MalformedInput,
        format!(
            "{}:(.eh_frame+{:#x}): {} against {target} is out of range: the unwind \
             table cannot reach it from where the layout put it",
            obj.name,
            { rela.r_offset },
            bald_elf_reloc_names::rtype_name(arch, rela.rtype()),
        ),
    )
    .into_anyhow()
}
