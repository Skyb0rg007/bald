//! Materialize a previously absent standard output section on first use.
//! Existing sections and section numbers keep their addresses and positions.
pub mod backing;
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_MEM_DISCARDABLE;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::OutputState;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::{Headers, SectionHeader};

fn read32(image: &Image<'_>, at: usize) -> Result<u32, String> {
    image
        .read_u32(at)
        .ok_or_else(|| "unreadable PE header".into())
}
fn put32(image: &mut Image<'_>, at: usize, value: u32) -> Result<(), String> {
    image.write(at, &value.to_le_bytes())
}
fn narrow(value: u64) -> Result<u32, String> {
    u32::try_from(value).map_err(|_| "new section exceeds PE's 32-bit image limits".into())
}

/// No allocation or header copy when all the outputs already exist.
pub fn prepare(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    image: &mut Image<'_>,
    headers: &Headers,
) -> Result<Option<Headers>, bald_relink_reason::Decline> {
    let mut changed = None;
    for (_, object) in objects {
        for (si, section) in object.sections.iter().enumerate() {
            if section.size_of_raw_data.max(section.virtual_size) == 0
                || section.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0
            {
                continue;
            }
            let name = object.section_name_at(si);
            let name = name.split(|&b| b == b'$').next().unwrap_or(name);
            if ![
                b".data".as_slice(),
                b".rdata",
                b".xdata",
                b".pdata",
                b".bss",
                b".tls",
                b".CRT",
            ]
            .contains(&name)
            {
                continue;
            }
            let output = state
                .merges
                .iter()
                .find(|(from, _)| from == name)
                .map(|(_, out)| *out as usize)
                .or_else(|| state.outputs.iter().position(|out| out.name == name));
            if let Some(index) = output.filter(|&i| state.outputs[i].rva != 0) {
                if state.outputs[index].file_off != 0
                    || section.characteristics & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA
                        != 0
                {
                    continue;
                }
                let current = changed.as_ref().unwrap_or(headers);
                let number = current
                    .sections
                    .iter()
                    .position(|h| u64::from(h.rva) == state.outputs[index].rva)
                    .ok_or("input output has no section header")?;
                let out = &mut state.outputs[index];
                let needed = out
                    .reserve
                    .1
                    .max(u64::from(section.size_of_raw_data))
                    .min(out.size);
                if let Some(backed) = backing::ensure(out, current, number, needed, true, image)? {
                    changed = Some(backed);
                }
                continue;
            }
            let alignment = objects
                .iter()
                .flat_map(|(_, o)| {
                    o.sections
                        .iter()
                        .enumerate()
                        .filter(move |(si, _)| {
                            o.section_name_at(*si).split(|&b| b == b'$').next() == Some(name)
                        })
                        .map(|(_, s)| bald_coff_types::align_of_characteristics(s.characteristics))
                })
                .max()
                .unwrap_or(1);
            let next = changed.get_or_insert_with(|| headers.clone());
            create(
                state,
                image,
                next,
                name,
                section.size_of_raw_data.max(section.virtual_size),
                alignment,
            )?;
        }
    }
    Ok(changed)
}

// Once another output follows .reloc it cannot grow by moving that output.
// Reserve its bounded future extent on first materialization, preserving all
// old addresses. An overlay (such as a COFF symbol table) is left in place.
fn reserve_reloc(
    state: &mut State,
    image: &mut Image<'_>,
    headers: &mut Headers,
) -> Result<(), String> {
    let directory_at = headers.directory_at(5);
    let Some(section) = headers.sections.last_mut() else {
        return Ok(());
    };
    if &section.name != b".reloc\0\0"
        || section.raw_offset as usize + section.raw_size as usize != image.len()
        || read32(image, directory_at)? != section.rva
    {
        return Ok(());
    }
    let size = section.raw_size.max(64 << 10);
    let raw = size
        .checked_next_multiple_of(headers.file_alignment.max(1))
        .ok_or("relocation reserve overflows")?;
    let initialized = read32(image, headers.optional + 8)?
        .checked_add(raw - section.raw_size)
        .ok_or("initialized data size overflows")?;
    image.resize(section.raw_offset as usize + raw as usize);
    put32(image, section.at + 8, size)?;
    put32(image, section.at + 16, raw)?;
    put32(image, headers.optional + 8, initialized)?;
    section.virtual_size = size;
    section.raw_size = raw;
    if let Some(out) = state
        .outputs
        .iter_mut()
        .find(|o| o.name == b".reloc" && o.rva == u64::from(section.rva))
    {
        out.size = u64::from(size);
    }
    Ok(())
}

fn create(
    state: &mut State,
    image: &mut Image<'_>,
    headers: &mut Headers,
    name: &[u8],
    needed: u32,
    alignment: u64,
) -> Result<(), bald_relink_reason::Decline> {
    let first = headers
        .sections
        .first()
        .ok_or("the image has no section headers")?
        .at;
    let at = first + headers.sections.len() * 40;
    let limit = read32(image, headers.optional + 60)? as usize;
    if at.checked_add(40).is_none_or(|end| end > limit)
        || image
            .read(at, 40)
            .is_none_or(|bytes| bytes.iter().any(|&b| b != 0))
    {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::Capacity,
            "the image's reserved section headers are full",
        ));
    }
    if let Some(at) = headers.overlay_start(image.base()) {
        image.resize(at);
    }
    reserve_reloc(state, image, headers)?;
    let bss = name == b".bss";
    let size = if matches!(name, b".tls" | b".CRT") {
        narrow(u64::from(needed).max(alignment).next_multiple_of(4096))?
    } else {
        narrow((u64::from(needed) + u64::from(needed) / 16 + (320 << 10)).next_multiple_of(4096))?
    };
    let rva = narrow(
        headers
            .sections
            .iter()
            .map(|s| u64::from(s.rva) + u64::from(s.virtual_size.max(s.raw_size)))
            .max()
            .unwrap_or(limit as u64)
            .next_multiple_of(u64::from(headers.section_alignment.max(1)).max(alignment)),
    )?;
    let raw_size = if bss {
        0
    } else {
        size.checked_next_multiple_of(headers.file_alignment.max(1))
            .ok_or("section size overflows")?
    };
    let raw_offset = if bss {
        0
    } else {
        narrow((image.len() as u64).next_multiple_of(u64::from(headers.file_alignment.max(1))))?
    };
    let end = narrow(
        (u64::from(rva) + u64::from(size))
            .next_multiple_of(u64::from(headers.section_alignment.max(1))),
    )?;
    let chars = if bss {
        0xc000_0080
    } else if name == b".tls" {
        state
            .outputs
            .iter()
            .find(|o| o.name == name)
            .map_or(0xc000_0040, |o| o.chars)
    } else if name == b".data" {
        0xc000_0040
    } else {
        0x4000_0040
    };
    let count = u16::try_from(headers.sections.len() + 1).map_err(|_| "too many PE sections")?;
    let mut record = [0u8; 40];
    record[..name.len()].copy_from_slice(name);
    for (offset, value) in [
        (8, size),
        (12, rva),
        (16, raw_size),
        (20, raw_offset),
        (36, chars),
    ] {
        record[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    if !bss {
        image.resize(raw_offset as usize + raw_size as usize);
    }
    image.write(at, &record)?;
    image.write(headers.optional - 18, &count.to_le_bytes())?;
    let sizes_at = headers.optional + if bss { 12 } else { 8 };
    put32(
        image,
        sizes_at,
        read32(image, sizes_at)?
            .checked_add(if bss { size } else { raw_size })
            .ok_or("PE data size overflows")?,
    )?;
    put32(image, headers.size_of_image_at(), end)?;
    let output = OutputState {
        name: name.to_vec(),
        chars,
        rva: u64::from(rva),
        file_off: u64::from(raw_offset),
        size: u64::from(size),
        reserve: (0, u64::from(size)),
        cursor: 0,
    };
    let out = match state.outputs.iter().position(|o| o.name == name) {
        Some(index) => {
            state.outputs[index] = output;
            index
        }
        None => {
            state.outputs.push(output);
            state.outputs.len() - 1
        }
    };
    if name == b".pdata" {
        state.pdata = Some((out as u32, 0));
    }
    headers.sections.push(SectionHeader {
        at,
        name: record[..8].try_into().unwrap(),
        virtual_size: size,
        rva,
        raw_size,
        raw_offset,
    });
    Ok(())
}

/// COMMON storage has no input section header from which prepare can infer it.
pub fn common(
    state: &mut State,
    image: &mut Image<'_>,
    headers: &Headers,
    size: u32,
    alignment: u64,
) -> Result<Option<Headers>, bald_relink_reason::Decline> {
    if state
        .outputs
        .iter()
        .any(|o| o.name == b".bss" && o.rva != 0)
    {
        return Ok(None);
    }
    let mut headers = headers.clone();
    create(state, image, &mut headers, b".bss", size, alignment)?;
    Ok(Some(headers))
}
