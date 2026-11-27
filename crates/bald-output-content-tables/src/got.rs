use anyhow::{Context, Result, bail};
use bald_elf_arch_dynamic::dtv_bias;
use bald_elf_types::Arch;
use bald_error::implementation::integer_context as int_context;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::GlobalSet;
use bald_output_apply_types::{RelocationLayout, UnappliedPlaces};
use bald_resolve_types::{Definition, Resolution};
#[derive(Clone, Copy)]
pub struct GotLayout<'view, 'link> {
    arch: Arch,
    lld: bool,
    ppc64_toc: u64,
    outsecs: &'view [OutputSection],
    got_sec: Option<OutputSectionId>,
    got_addr: u64,
    got: &'view GotTable,
    values: &'view [&'link [SymbolValue]],
    tls_base: u64,
    tp_addr: u64,
    shared: bool,
    /// No loader will fill module ids: a static image or static PIE.
    no_loader: bool,
    /// `_DYNAMIC`, or zero in a static image: s390x's and SPARC's GOT[0].
    dynamic_addr: u64,
    /// `--no-apply-dynamic-relocs`: address slots the loader fills stay zero.
    unapplied: Option<UnappliedPlaces<'view>>,
    global_flags: &'view [u8],
    files: &'view [FileRef<'link>],
    pie: bool,
    arm_plt: bool,
    memtag: Option<&'view bald_aarch64_memtag::relocations::Tags>,
}
impl<'view, 'link> GotLayout<'view, 'link> {
    pub fn of(relocation: RelocationLayout<'view, 'link>, got_sec: Option<OutputSectionId>) -> Self {
        let dynamic = relocation.dynamic.as_ref();
        Self {
            arch: relocation.arch,
            lld: relocation.lld,
            ppc64_toc: relocation.ppc64_toc,
            outsecs: relocation.outsecs,
            got_sec,
            got_addr: relocation.got_addr,
            got: relocation.got,
            values: relocation.values,
            tls_base: relocation.tls_vaddr,
            tp_addr: relocation.tp_addr,
            shared: relocation.shared,
            no_loader: dynamic.is_none_or(|dynamic| !dynamic.loader),
            dynamic_addr: relocation.dynamic_addr,
            unapplied: relocation.unapplied,
            global_flags: relocation.global_flags,
            files: relocation.files,
            pie: relocation.pie,
            // Only PIC outputs emit base-relative GOT records. Fixed images
            // retain their absolute addresses when no loader record fills them.
            memtag: dynamic.filter(|_| relocation.pie).and_then(|dynamic| dynamic.memtag),
            arm_plt: relocation.arch.is_arm() && dynamic.is_some_and(|dynamic| dynamic.plt_sec.is_some()),
        }
    }
    #[inline(always)]
    fn tagged_size(&self, resolution: &Resolution<'_>, target: GotTarget) -> Option<u64> {
        self.memtag.and_then(|tags| match target {
            GotTarget::Global(global) => tags.global_size(self.files, resolution, global),
            GotTarget::Local(file, symbol) => tags.size(self.files, resolution, InputSymbolId::new(file, symbol)),
        })
    }
    /// True for GLOB_DAT, or an unapplied base-relative slot not packed in RELR.
    /// The loader supplies the slot without reading its current contents.
    fn loader_fills(&self, imports: &GlobalSet, target: GotTarget) -> bool {
        let Some(unapplied) = self.unapplied else {
            return false;
        };
        let relative = self.pie && !unapplied.relr && !unapplied.apply_relative;
        match target {
            GotTarget::Global(global) => {
                imports.contains(&global)
                    || (relative && self.global_flags[global.index()] & bald_reloc_scan::GF_BASE_REL != 0)
            }
            GotTarget::Local(file, symbol) => {
                let symbol = &self.files[file.index()].symbols[symbol.index()];
                relative && !symbol.is_abs() && !symbol.is_undef()
            }
        }
    }
}
pub fn write(output: &mut [u8], resolution: &Resolution, layout: GotLayout<'_, '_>) -> Result<()> {
    let Some(got_section) = layout.got_sec else {
        return Ok(());
    };
    let output_section = layout.outsecs.get(got_section.index()).context("GOT output-section index is out of range")?;
    if output_section.is_nobits() {
        return Ok(());
    }
    let own_module = !bald_got_types::tls::own_module_dynamic(layout.arch, layout.lld, layout.shared, layout.pie);
    let tls_base = layout.tls_base;
    let target_value = |target: GotTarget| -> Result<u64> {
        Ok(match target {
            GotTarget::Global(index) => {
                let global = &resolution.globals[index.index()];
                // A deferred-undefined slot target (`call *___tls_get_addr@GOT`
                // kept with no definition) has no address to store.
                let Some(value) = global.value() else {
                    return Err(bald_error::resolution(format!(
                        "undefined symbol {} (reference survived TLS relaxation)",
                        String::from_utf8_lossy(global.name())
                    )));
                };
                value
            }
            GotTarget::Local(file, section) => layout.values[file.index()][section.index()].resolved_value(),
        })
    };
    let loader_bound = |target: GotTarget| -> bool {
        matches!(target, GotTarget::Global(index)
            if layout.global_flags[index.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0)
    };
    let weak_undefined = |target: GotTarget| -> bool {
        matches!(target, GotTarget::Global(index)
            if matches!(resolution.globals[index.index()].def, Definition::WeakUndef))
    };
    let dtp_value = |target| -> Result<u64> {
        Ok(if weak_undefined(target) { 0 } else { target_value(target)?.wrapping_sub(tls_base) }
            .wrapping_sub(dtv_bias(layout.arch)))
    };
    let word = usize::try_from(layout.arch.word_size()).map_err(|e| int_context(e, "ELF word size exceeds usize"))?;
    let prefix = layout.got_addr.checked_sub(output_section.addr).context("GOT begins before its output section")?;
    let section_start =
        usize::try_from(output_section.offset.checked_add(prefix).context("GOT file offset overflows")?)
            .map_err(|e| int_context(e, "GOT output offset exceeds usize"))?;
    let section_size =
        usize::try_from(output_section.size.checked_sub(prefix).context("GOT begins past its output section")?)
            .map_err(|e| int_context(e, "GOT output size exceeds usize"))?;
    let section_end = section_start.checked_add(section_size).context("GOT output range overflows usize")?;
    if section_end > output.len() {
        bail!("GOT output range exceeds the image");
    }
    // Shared all-import GOTs use GLOB_DAT and avoid per-slot membership lookups.
    if layout.arch == Arch::X86_64
        && layout.shared
        && layout.got.entries.len() >= 64
        && layout.unapplied.is_some_and(|places| places.apply_relative && places.glob_dat.len() == layout.got.entries.len())
        && layout.got.entries.iter().all(|(entry, _)| matches!(entry,
            GotEntry::Addr(GotTarget::Global(global)) if layout.global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0))
        && write_addresses(&mut output[section_start..section_end], &layout.got.entries, |_| Ok(0))?
    {
        return Ok(());
    }
    // Straight in the target's order: on a REL target the dynamic writer
    // puts addends in these slots concurrently, in that order too.
    let big = layout.arch.big_endian();
    let put = |output: &mut [u8], offset: usize, value: u64| {
        bald_elf_byteorder::write(output, offset, word, big, value);
    };
    // The s390x psABI reserves GOT[0..3] and has GOT[0] hold the link-time
    // address of `_DYNAMIC` (see `GotTable::new`). GNU ld does the same on
    // SPARC, where glibc's static PIE start-up reads it, and ppc32 reserves
    // GOT[0] for it for the same reason.
    if (matches!(layout.arch, Arch::Aarch64 | Arch::Aarch64Be) && !layout.lld
        || matches!(
            layout.arch,
            Arch::S390x
                | Arch::Sparc64
                | Arch::Ppc32
                | Arch::Riscv64
                | Arch::Riscv64Be
                | Arch::Riscv32
                | Arch::Riscv32Be
        ))
        && section_size >= word
        || (layout.arch.is_arm() || layout.arch.is_loongarch())
            && !layout.arm_plt
            && layout.got.entries.first().map_or(layout.got.size, |entry| entry.1) >= layout.got.word
            && section_size >= word
    {
        let base = section_start + layout.got.ppc32_base as usize;
        // Secure PLT has a data-only GOT; the BSS-PLT blrl header is unused.
        put(output, base, layout.dynamic_addr);
    }
    // The psABI's reserved `.got[0]`: the TOC pointer, a link-time value.
    if layout.arch.is_ppc64() && section_size >= word {
        put(output, section_start, layout.ppc64_toc);
    }
    if word == 8
        && !big
        && layout.got.entries.len() >= 64
        && let Some(tags) = layout.memtag
    {
        let entries = &layout.got.entries;
        let zeroed = if let Some((GotEntry::Addr(GotTarget::Local(file, _)), _)) = entries.first() {
            let first_global = layout.files[file.index()].first_global;
            zero_tagged_addresses(
                &mut output[section_start..section_end],
                entries,
                tags.symbols(),
                |target, origin| local_origin_matches(target, origin, *file, first_global),
            )?
        } else {
            zero_tagged_addresses(
                &mut output[section_start..section_end],
                entries,
                tags.symbols(),
                |target, origin| {
                    let GotTarget::Global(global) = target else { return false };
                    selected_origin_matches(resolution.globals[global.index()].def, origin)
                },
            )?
        };
        if zeroed {
            return Ok(());
        }
    }
    if word == 8
        && layout.got.entries.len() >= 64
        && let Some((first, count)) = layout.got.thread_offset_span(|target| layout.shared || loader_bound(target))
    {
        // Preserve the generic writer's no-write behavior, including reused bytes.
        address_slots(&mut output[section_start..section_end], first, count)?;
        return Ok(());
    }
    let imports = layout.unapplied.map(|unapplied| GlobalSet::from_slice(unapplied.glob_dat, resolution.globals.len()));
    // Fixed-width ordinary slots need one range check, including local targets.
    // Reserved ABI words above remain outside the entries' contiguous span.
    if word == 8 && !big && layout.got.entries.len() >= 64 {
        let slots = &mut output[section_start..section_end];
        let written = if layout.memtag.is_none() && layout.unapplied.is_none() {
            write_addresses(slots, &layout.got.entries, target_value)?
        } else {
            write_addresses(slots, &layout.got.entries, |target| {
                if layout.tagged_size(resolution, target).is_some()
                    || imports.as_ref().is_some_and(|imports| layout.loader_fills(imports, target))
                {
                    Ok(0)
                } else {
                    target_value(target)
                }
            })?
        };
        if written {
            return Ok(());
        }
    }
    for &(entry, got_offset) in &layout.got.entries {
        let write_size = match entry {
            GotEntry::TlsDesc(_) => continue,
            GotEntry::AuthTlsDesc(_) => word * 2,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex => {
                word.checked_mul(2).context("GOT TLS-index width overflows usize")?
            }
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_) => word,
        };
        let offset = usize::try_from(got_offset).map_err(|e| int_context(e, "GOT entry offset exceeds usize"))?;
        let end = offset.checked_add(write_size).context("GOT entry range overflows usize")?;
        if end > section_size {
            bail!("GOT entry range exceeds its output section");
        }
    }
    for &(entry, got_offset) in &layout.got.entries {
        // The preflight above proved every write fits the section.
        let output_offset = || section_start + got_offset as usize;
        match entry {
            GotEntry::Addr(_) | GotEntry::AddrAt(..) => {
                let (target, addend) = layout.got.address_entry(entry).context("missing addended GOT target")?;
                if let Some(size) = layout.tagged_size(resolution, target) {
                    // An out-of-object addend is undone in the place; the
                    // loader supplies the tagged base and its RELA addend.
                    let value = if addend < 0 || addend as u64 >= size { addend.wrapping_neg() as u64 } else { 0 };
                    put(output, output_offset(), value);
                } else if !imports.as_ref().is_some_and(|imports| layout.loader_fills(imports, target)) {
                    put(output, output_offset(), target_value(target)?.wrapping_add(addend as u64));
                }
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => {
                let (target, addend) = layout.got.dtpoff_entry(entry).context("missing GOT DTP-relative target")?;
                if !loader_bound(target) {
                    let value = dtp_value(target)?.wrapping_add_signed(addend);
                    put(output, output_offset(), value);
                }
            }
            GotEntry::TpOff(_) | GotEntry::TpOffAt(..) => {
                let (target, addend) = layout.got.tpoff_entry(entry).context("missing GOT TP-relative target")?;
                if !(layout.shared || loader_bound(target)) {
                    // Undefined weak TLS slots have TP offset zero, even unrelaxed.
                    let value =
                        if weak_undefined(target) { 0 } else { target_value(target)?.wrapping_sub(layout.tp_addr) };
                    put(output, output_offset(), value.wrapping_add_signed(addend));
                }
            }
            GotEntry::NegTpOff(target) => {
                if !(layout.shared || loader_bound(target)) {
                    put(
                        output,
                        output_offset(),
                        if weak_undefined(target) { 0 } else { layout.tp_addr.wrapping_sub(target_value(target)?) },
                    );
                }
            }
            GotEntry::TlsIndex(target) => {
                if !loader_bound(target) {
                    let value = dtp_value(target)?;
                    put(output, output_offset() + word, value);
                }
                // Non-loader-bound executable TLS uses its known module ID.
                if layout.no_loader || own_module && !loader_bound(target) {
                    put(output, output_offset(), 1);
                }
            }
            GotEntry::TlsLdIndex => {
                if layout.no_loader || own_module {
                    put(output, output_offset(), 1);
                }
            }
            GotEntry::TlsDesc(_) | GotEntry::AuthAddr(_) | GotEntry::AuthTlsDesc(_) => {}
        }
    }
    bald_aarch64_pauth_got::write_schemas(
        output,
        layout.got,
        section_start,
        big,
        resolution,
        layout.files,
        layout.global_flags,
    )?;
    Ok(())
}
/// Ordinary contiguous address slots need one range check and fixed LE words.
#[inline]
fn write_addresses(
    output: &mut [u8],
    entries: &[(GotEntry, u64)],
    value: impl Fn(GotTarget) -> Result<u64>,
) -> Result<bool> {
    let Some(&(_, first)) = entries.first() else {
        return Ok(true);
    };
    if !entries.iter().enumerate().all(|(index, &(entry, offset))| {
        matches!(entry, GotEntry::Addr(_)) && offset == first.wrapping_add(index as u64 * 8)
    }) {
        return Ok(false);
    }
    let slots = address_slots(output, first, entries.len())?;
    for (&(entry, _), slot) in entries.iter().zip(slots.as_chunks_mut::<8>().0) {
        let GotEntry::Addr(target) = entry else { unreachable!() };
        slot.copy_from_slice(&value(target)?.to_le_bytes());
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
fn address_slots(output: &mut [u8], first: u64, count: usize) -> Result<&mut [u8]> {
    let start = usize::try_from(first).map_err(|e| int_context(e, "GOT entry offset exceeds usize"))?;
    let end =
        count.checked_mul(8).and_then(|bytes| start.checked_add(bytes)).context("GOT entry range overflows usize")?;
    output.get_mut(start..end).context("GOT entry range exceeds its output section")
}
/// All identities and offsets must match before the output is changed.
#[inline]
fn zero_tagged_addresses(
    output: &mut [u8],
    entries: &[(GotEntry, u64)],
    origins: &[InputSymbolId],
    matches_origin: impl Fn(GotTarget, InputSymbolId) -> bool,
) -> Result<bool> {
    if entries.len() != origins.len() {
        return Ok(false);
    }
    let Some(&(_, first)) = entries.first() else {
        return Ok(true);
    };
    if !entries.iter().zip(origins).enumerate().all(|(index, (&(entry, offset), &origin))| {
        let GotEntry::Addr(target) = entry else { return false };
        offset == first.wrapping_add(index as u64 * 8) && matches_origin(target, origin)
    }) {
        return Ok(false);
    }
    address_slots(output, first, entries.len())?.fill(0);
    Ok(true)
}

#[inline(always)]
fn local_origin_matches(target: GotTarget, origin: InputSymbolId, file: FileId, first_global: usize) -> bool {
    matches!(target, GotTarget::Local(owner, symbol) if owner == file && origin.file == file
        && symbol == origin.sym && symbol.index() < first_global)
}
#[inline(always)]
fn selected_origin_matches(definition: Definition, origin: InputSymbolId) -> bool {
    matches!(definition, Definition::Section(winner) if winner == origin)
}
