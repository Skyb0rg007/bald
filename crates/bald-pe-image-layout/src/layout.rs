use anyhow::{Context, Result, bail};
use bald_coff_types::{IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_READ};
use bald_error::implementation::integer_context as int_context;
use bald_pe_write_plan::OutSec;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::build_reloc;
use bald_pe_write_types::{
    OutputSectionId,
    bounds::{checked_align_up, checked_pe_size},
};
pub struct ImageLayout {
    pub headers_size: u64,
    pub explicit_reloc: Option<u64>,
    next_rva: u64,
    pub next_file_offset: u64,
    image_end: u64,
}
impl ImageLayout {
    /// The prefix preceding deferred DWARF sections, for exact `.reloc` placement.
    pub fn prefix(&self, next_rva: u64, next_file_offset: u64) -> Self {
        Self {
            headers_size: self.headers_size,
            explicit_reloc: self.explicit_reloc,
            next_rva,
            next_file_offset,
            image_end: next_rva,
        }
    }
}
/// Normal output order ends in DWARF. Explicit section layouts retain their order.
pub fn debug_tail(prepared: &Prepared<'_>, objects: &[bald_coff::CoffObject<'_>]) -> Option<usize> {
    let first = prepared
        .order
        .iter()
        .position(|id| bald_coff_types::section_family::is_dwarf(&prepared.outsecs[id.index()].name))?;
    if !prepared.order[first..]
        .iter()
        .all(|id| bald_coff_types::section_family::is_dwarf(&prepared.outsecs[id.index()].name))
    {
        return None;
    }
    // An explicit /MERGE can put loaded data in a debug-named section. Keep that user-directed geometry; it is not a deferred DWARF tail.
    for (object, places) in objects.iter().zip(&prepared.placements) {
        for (si, place) in places.iter().enumerate() {
            if !place.dropped
                && !place.folded
                && !object.is_kept_dwarf(si)
                && bald_coff_types::section_family::is_dwarf(&prepared.outsecs[place.out.index()].name)
            {
                return None;
            }
        }
    }
    Some(first)
}
pub struct RelocLayout {
    pub directory: [u64; 2],
    pub image_end: u64,
}
/// `pe_offset`: where the PE header starts, after the DOS program.
fn place_sections(
    prepared: &mut Prepared<'_>,
    pe_offset: usize,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<ImageLayout> {
    place_sections_impl::<false>(prepared, pe_offset, reuse, &[], &[], 0)
}
pub fn place_sections_at(
    prepared: &mut Prepared<'_>,
    pe_offset: usize,
    reuse: Option<&bald_relink_reuse::Session>,
    starts: &[(String, u64)],
    ids: &[(OutputSectionId, u64)],
    image_base: u64,
) -> Result<ImageLayout> {
    if starts.is_empty() && ids.is_empty() {
        return place_sections(prepared, pe_offset, reuse);
    }
    let mut layout = place_sections_impl::<true>(prepared, pe_offset, reuse, starts, ids, image_base)?;
    let reloc = starts.iter().rev().find(|(name, _)| name == ".reloc").map(|(_, address)| address).or_else(|| {
        ids.iter().find(|(id, _)| prepared.outsecs[id.index()].name == b".reloc").map(|(_, address)| address)
    });
    if let Some(address) = reloc {
        let rva = address.checked_sub(image_base).context("PE section address is below the image base")?;
        anyhow::ensure!(
            rva >= checked_align_up(layout.headers_size, prepared.sect_align)?,
            "PE section overlaps image headers"
        );
        anyhow::ensure!(rva % prepared.sect_align.max(4) == 0, "PE section address is not a multiple of its alignment");
        checked_pe_size(rva, "relocation RVA")?;
        layout.explicit_reloc = Some(rva);
    }
    Ok(layout)
}

fn place_sections_impl<const EXPLICIT: bool>(
    prepared: &mut Prepared<'_>,
    pe_offset: usize,
    reuse: Option<&bald_relink_reuse::Session>,
    starts: &[(String, u64)],
    ids: &[(bald_pe_write_types::OutputSectionId, u64)],
    image_base: u64,
) -> Result<ImageLayout> {
    // LLD sizes headers before removing sections holding only empty chunks.
    // Merged shadows have already joined their destination and do not count.
    let section_count = if prepared.gnu_ld {
        prepared.order.len()
    } else {
        let mut chunks = vec![false; prepared.outsecs.len()];
        for placement in prepared.placements.iter().flatten().filter(|p| !p.dropped && !p.folded) {
            chunks[prepared.canonical(placement.out).index()] = true;
        }
        prepared
            .outsecs
            .iter()
            .enumerate()
            .filter(|(i, section)| {
                prepared.canonical(OutputSectionId::from_usize_unchecked(*i)).index() == *i
                    && (chunks[*i] || section.size != 0)
            })
            .count()
    };
    // GNU ld sizes the headers exactly, with a slot for .reloc unless
    // relocations are disabled, and PE32's 224-byte optional header.
    let spare = match (prepared.reserves.is_empty(), prepared.gnu_ld && prepared.fixed) {
        (false, _) => 6,
        (true, true) => 0,
        (true, false) => 1,
    };
    let optional_header = if prepared.gnu_ld && prepared.i386 { 224 } else { 240 };
    let nsec_hint = section_count.checked_add(spare).context("PE section count overflows usize")?;
    let section_headers = u64::try_from(nsec_hint)
        .map_err(|e| int_context(e, "PE section count exceeds u64"))?
        .checked_mul(40)
        .context("PE section-header size overflows u64")?;
    let headers_size = u64::try_from(pe_offset + 4 + 20 + optional_header)
        .map_err(|e| int_context(e, "PE fixed-header size exceeds u64"))?
        .checked_add(section_headers)
        .context("PE header size overflows u64")?;
    let headers_size = checked_align_up(headers_size, prepared.file_align)?;
    let mut by_id = if ids.is_empty() { Vec::new() } else { vec![None; prepared.outsecs.len()] };
    for &(id, address) in ids {
        by_id[id.index()] = Some(address);
    }
    let mut rva = checked_align_up(headers_size, prepared.sect_align)?;
    let mut file_offset = headers_size;
    let mut image_end = rva;
    let mut file_end = headers_size;
    let direct_mapping = prepared.sect_align < 0x1000 && prepared.sect_align >= prepared.file_align;
    for &index in &prepared.order {
        let section = prepared
            .outsecs
            .get_mut(index.index())
            .with_context(|| format!("PE section order references missing section {}", index.index()))?;
        let explicit = if EXPLICIT {
            starts
                .iter()
                .rev()
                .find(|(name, _)| name.as_bytes() == section.name)
                .map(|(_, address)| address)
                .or_else(|| by_id.get(index.index()).and_then(Option::as_ref))
                .map(|address| address.checked_sub(image_base).context("PE section address is below the image base"))
                .transpose()?
        } else {
            None
        };
        if let Some(address) = explicit {
            anyhow::ensure!(
                address >= checked_align_up(headers_size, prepared.sect_align)?,
                "PE section overlaps image headers"
            );
            anyhow::ensure!(
                address % prepared.sect_align == 0,
                "PE section address is not a multiple of its alignment"
            );
            rva = address;
        }
        let (end, addresses) = bald_layout_sequence::place(
            if explicit.is_some() { None } else { reuse },
            b"pe-virtual",
            rva,
            &[(
                if explicit.is_some() {
                    1
                } else {
                    if prepared.gnu_ld { prepared.sect_align.max(section.align) } else { prepared.sect_align }
                },
                section.size,
            )],
        )?;
        section.rva = addresses[0];
        rva = end;
        if EXPLICIT {
            image_end = image_end.max(end);
        }
        if section.raw_size() != 0 {
            let size = checked_align_up(section.raw_size(), prepared.file_align)?;
            // Preserve direct mapping for compatible sub-page alignments. A larger file alignment needs sequential raw blocks to avoid rounding several RVAs to the same file offset.
            if direct_mapping {
                file_offset = section.rva;
            }
            let (end, addresses) =
                bald_layout_sequence::place(reuse, b"pe-file", file_offset, &[(prepared.file_align, size)])?;
            section.file_off = addresses[0];
            file_offset = end;
            if EXPLICIT {
                file_end = file_end.max(end);
            }
        } else {
            // Flat-mapped images require this equality even for virtual-only BSS.
            section.file_off = if direct_mapping { section.rva } else { 0 };
        }
        checked_pe_size(section.rva, "section RVA")?;
        checked_pe_size(section.size, "section size")?;
        checked_pe_size(section.file_off, "section file offset")?;
    }
    if EXPLICIT {
        file_offset = file_end;
        prepared.order.sort_by_key(|id| prepared.outsecs[id.index()].rva);
        for pair in prepared.order.windows(2) {
            let first = &prepared.outsecs[pair[0].index()];
            let second = &prepared.outsecs[pair[1].index()];
            anyhow::ensure!(first.rva + first.size <= second.rva, "PE output sections overlap");
        }
    }
    let image_end = checked_align_up(if EXPLICIT { image_end } else { rva }, prepared.sect_align)?;
    checked_pe_size(headers_size, "header size")?;
    checked_pe_size(image_end, "image size")?;
    checked_pe_size(file_offset, "file size")?;
    usize::try_from(file_offset).map_err(|e| int_context(e, "PE file size exceeds usize"))?;
    bald_pe_directory_merge::place_virtual(prepared)?;
    Ok(ImageLayout {
        explicit_reloc: None,
        headers_size,
        next_rva: if EXPLICIT { image_end } else { rva },
        next_file_offset: file_offset,
        image_end,
    })
}

pub fn section_numbers(prepared: &Prepared<'_>) -> Result<Vec<u16>> {
    let mut numbers = vec![0; prepared.outsecs.len()];
    for (index, &out) in prepared.order.iter().enumerate() {
        numbers[out.index()] = u16::try_from(index + 1).map_err(|e| int_context(e, "too many PE output sections"))?;
    }
    for (id, merged) in prepared.merged.iter().enumerate() {
        if let Some(merged) = merged {
            numbers[id] = numbers[merged.target.index()];
        }
    }
    Ok(numbers)
}

pub fn append_base_relocations(
    file: &mut Vec<u8>,
    prepared: &mut Prepared<'_>,
    layout: &ImageLayout,
    section_numbers: &mut Vec<u16>,
    sites: &[(u64, u16)],
) -> Result<RelocLayout> {
    let bytes = build_reloc(sites)?;
    let size = u64::try_from(bytes.len()).map_err(|e| int_context(e, "PE relocation table exceeds u64"))?;
    if let Some((id, off, reserved)) = prepared.script_reloc {
        anyhow::ensure!(size == reserved, "PE scripted relocation storage changed");
        let section = &prepared.outsecs[id.index()];
        let at = usize::try_from(section.file_off + off)?;
        file.get_mut(at..at + bytes.len())
            .context("PE scripted relocation table exceeds image")?
            .copy_from_slice(&bytes);
        return Ok(RelocLayout {
            directory: if size == 0 { [0, 0] } else { [section.rva + off, size] },
            image_end: layout.image_end,
        });
    }
    if bytes.is_empty() {
        return Ok(RelocLayout { directory: [0, 0], image_end: layout.image_end });
    }

    let rva = match layout.explicit_reloc {
        Some(rva) => rva,
        None => checked_align_up(layout.next_rva, prepared.sect_align)?,
    };
    let end = rva.checked_add(size).context("PE relocation image layout overflows u64")?;
    if layout.explicit_reloc.is_some() {
        for &index in &prepared.order {
            let section = &prepared.outsecs[index.index()];
            anyhow::ensure!(
                section.rva + section.size <= rva || end <= section.rva,
                "PE output sections overlap deferred .reloc"
            );
        }
    }
    let file_offset = if prepared.sect_align < 0x1000 && prepared.sect_align >= prepared.file_align {
        rva
    } else {
        checked_align_up(layout.next_file_offset, prepared.file_align)?
    };
    let file_size = file_offset
        .checked_add(checked_align_up(size, prepared.file_align)?)
        .context("PE relocation file layout overflows u64")?;
    let image_end = checked_align_up(
        rva.checked_add(size).context("PE relocation image layout overflows u64")?,
        prepared.sect_align,
    )?
    .max(layout.image_end);
    checked_pe_size(rva, "relocation RVA")?;
    checked_pe_size(size, "relocation size")?;
    checked_pe_size(file_offset, "relocation file offset")?;
    checked_pe_size(file_size, "file size")?;
    checked_pe_size(image_end, "image size")?;
    let output_size = usize::try_from(file_size).map_err(|e| int_context(e, "PE file size exceeds usize"))?;
    let output_offset = usize::try_from(file_offset).map_err(|e| int_context(e, "PE file offset exceeds usize"))?;
    prepared.outsecs.push(OutSec {
        name: b".reloc".to_vec(),
        chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
        align: 4,
        size,
        rva,
        file_off: file_offset,
        has_raw: true,
        initialized_size: None,
    });
    prepared.order.push(OutputSectionId::from_usize_unchecked(prepared.outsecs.len() - 1));
    section_numbers
        .push(u16::try_from(prepared.order.len()).map_err(|e| int_context(e, "too many PE output sections"))?);
    file.resize(output_size.max(file.len()), 0);
    let end = output_offset.checked_add(bytes.len()).context("PE relocation output range overflows usize")?;
    file.get_mut(output_offset..end).context("PE relocation output range exceeds the image")?.copy_from_slice(&bytes);
    Ok(RelocLayout { directory: [rva, size], image_end })
}

/// GNU ld's entry for an executable whose entry symbol is undefined: the start of `.text`, with a warning when `-e` named the symbol. Otherwise (`entry_fallback` unset, lld-link) it is an error.
pub fn fallback_entry(
    prepared: &Prepared<'_>,
    opts: &bald_pe_write_plan::PeOptions,
    warnings: &mut Vec<bald_pe_warning::Warning>,
) -> Result<u64> {
    let Some(warn) = opts.entry_fallback else {
        bail!("undefined entry symbol `{}`", opts.entry);
    };
    if let Some(rva) = numeric_entry(opts) {
        return Ok(rva);
    }
    let text = (prepared.outsecs.iter()).find(|section| section.name == b".text");
    let rva = text.map_or(0, |section| section.rva);
    if warn {
        let i386 = opts.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
        warnings.push(
            format!(
                "cannot find entry symbol {}; defaulting to {:0width$x}",
                opts.entry,
                opts.image_base + rva,
                width = if i386 { 8 } else { 16 }
            )
            .into(),
        );
    }
    Ok(rva)
}

/// GNU ld's entry named by a number rather than a symbol (`-e 0x140001010`): that address's RVA, wrapping in 32 bits, or 0 for address 0.
pub fn numeric_entry(opts: &bald_pe_write_plan::PeOptions) -> Option<u64> {
    opts.entry_fallback?;
    let i386 = opts.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    // An i386 entry name takes the C underscore before it is looked up.
    let text = match opts.entry.strip_prefix('_') {
        Some(text) if i386 => text,
        _ => opts.entry.as_str(),
    };
    let address = if text.is_empty() { 0 } else { parse_c_number(text)? };
    Some(if address == 0 { 0 } else { u64::from(address.wrapping_sub(opts.image_base) as u32) })
}

/// A whole C integer literal: `0x` hexadecimal, `0` octal or decimal.
fn parse_c_number(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if text.len() > 1
        && let Some(octal) = text.strip_prefix('0')
    {
        u64::from_str_radix(octal, 8).ok()
    } else {
        text.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnu_numeric_entries_are_addresses() {
        let mut opts = bald_pe_write_plan::PeOptions {
            entry_fallback: Some(true),
            image_base: 0x1_4000_0000,
            ..Default::default()
        };
        let entry = |opts: &mut bald_pe_write_plan::PeOptions, text: &str| {
            opts.entry = text.to_owned();
            numeric_entry(opts)
        };
        assert_eq!(entry(&mut opts, "0x140001010"), Some(0x1010));
        assert_eq!(entry(&mut opts, "0x10"), Some(0xc000_0010));
        assert_eq!(entry(&mut opts, "0"), Some(0));
        assert_eq!(entry(&mut opts, ""), Some(0));
        opts.machine = bald_coff_types::IMAGE_FILE_MACHINE_I386;
        assert_eq!(entry(&mut opts, "_"), Some(0));
        assert_eq!(entry(&mut opts, "main"), None);
        opts.entry_fallback = None;
        assert_eq!(entry(&mut opts, "0x140001010"), None);
    }

    #[test]
    fn checked_alignment_rejects_invalid_or_overflowing_inputs() {
        assert_eq!(checked_align_up(0x1001, 0x1000).unwrap(), 0x2000);
        assert!(checked_align_up(1, 0).is_err());
        assert!(checked_align_up(u64::MAX, 0x1000).is_err());
    }

    #[test]
    fn pe_size_check_enforces_the_format_boundary() {
        checked_pe_size(u64::from(u32::MAX), "test").unwrap();
        assert!(checked_pe_size(u64::from(u32::MAX) + 1, "test").is_err());
    }
}
