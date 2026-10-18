//! Refresh loader directory roots after the owning contributions are relocated.
pub mod fixed;
pub mod template;
use bald_coff::CoffObject;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;

fn definition(state: &State, names: &[&[u8]]) -> Option<u64> {
    names.iter().find_map(|name| match state.resolve(name) {
        Some(Resolved::Defined { rva, .. }) => Some(rva),
        _ => None,
    })
}
fn location(state: &State, rva: u64, len: u64) -> Option<usize> {
    state.outputs.iter().find_map(|out| {
        let offset = rva.checked_sub(out.rva)?;
        (offset.checked_add(len)? <= out.size)
            .then(|| usize::try_from(out.file_off.checked_add(offset)?).ok())
            .flatten()
    })
}
fn read32(image: &Image<'_>, at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        image
            .read(at, 4)
            .ok_or("loader metadata is outside the image")?
            .as_ref()
            .try_into()
            .unwrap(),
    ))
}
fn write(image: &mut Image<'_>, at: usize, bytes: &[u8]) -> Result<(), String> {
    if image.read(at, bytes.len()).as_deref() != Some(bytes) {
        image.write(at, bytes)?;
    }
    Ok(())
}
fn directory(
    image: &mut Image<'_>,
    headers: &Headers,
    index: usize,
    rva: u64,
    len: u32,
) -> Result<(), String> {
    let rva = u32::try_from(rva).map_err(|_| "loader directory RVA exceeds u32")?;
    write(
        image,
        headers.directory_at(index),
        &[rva.to_le_bytes(), len.to_le_bytes()].concat(),
    )
}
/// As the full writer checks load-config Size, refuse to read a following
/// contribution through a newly edited metadata object's declared extent.
fn contribution_bound(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    rva: u64,
    len: u64,
) -> Result<(), String> {
    for ((_, object), layout) in objects.iter().zip(layouts) {
        for placed in &layout.placed {
            let start = state.outputs[placed.out as usize]
                .rva
                .checked_add(placed.off)
                .ok_or("loader contribution address overflows")?;
            let size = u64::from(object.sections[placed.section].size_of_raw_data);
            if rva >= start && rva - start < size && len > size - (rva - start) {
                return Err("loader metadata extends past its owning contribution".into());
            }
        }
    }
    Ok(())
}

pub fn rewrite(
    state: &mut State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &mut Image<'_>,
    guarded: bool,
) -> Result<(), bald_relink_reason::Decline> {
    let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let tls_name = if pe32 {
        b"__tls_used".as_slice()
    } else {
        b"_tls_used"
    };
    let tls = definition(state, &[tls_name]);
    if tls.is_some() || !state.tls_alignments.is_empty() {
        state
            .tls_alignments
            .retain(|&(object, _)| !state.in_patch.contains(&(object as usize)));
        for ((oi, object), layout) in objects.iter().zip(layouts) {
            let alignment = layout
                .placed
                .iter()
                .filter(|p| {
                    let name = object.section_name_at(p.section);
                    name == b".tls" || name.starts_with(b".tls$")
                })
                .map(|p| {
                    bald_coff_types::align_of_characteristics(
                        object.sections[p.section].characteristics,
                    )
                })
                .max()
                .unwrap_or(0)
                .min(8192);
            if alignment != 0 {
                state.tls_alignments.push((*oi as u32, alignment as u16));
            }
        }
        state.tls_alignments.sort_unstable();
    }
    if let Some(rva) = tls {
        let len = if pe32 { 24 } else { 40 };
        contribution_bound(state, objects, layouts, rva, len)?;
        let at = location(state, rva, len).ok_or("the TLS directory is outside the image")?;
        image
            .read(at, len as usize)
            .ok_or("the TLS directory is truncated")?;
        if state
            .outputs
            .iter()
            .any(|out| out.name == b".tls" && out.rva != 0)
        {
            let alignment = state
                .tls_alignments
                .iter()
                .map(|&(_, a)| a)
                .max()
                .unwrap_or(0);
            let bits = if alignment == 0 {
                0
            } else {
                (alignment.trailing_zeros() + 1) << 20
            };
            let field = at + if pe32 { 20 } else { 36 };
            let flags = (read32(image, field)? & !bald_coff_types::IMAGE_SCN_ALIGN_MASK) | bits;
            write(image, field, &flags.to_le_bytes())?;
        }
        directory(image, headers, 9, rva, len as u32)?;
    } else {
        directory(image, headers, 9, 0, 0)?;
    }
    let config = definition(state, &[b"_load_config_used", b"__load_config_used"]);
    if guarded
        && config.is_some_and(|rva| {
            objects.iter().zip(layouts).any(|((_, object), layout)| {
                layout.placed.iter().any(|p| {
                    let start = state.outputs[p.out as usize].rva + p.off;
                    rva >= start
                        && rva - start < u64::from(object.sections[p.section].size_of_raw_data)
                })
            })
        })
    {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::Capability,
            "CFG load-configuration edits require refreshed synthetic table bindings",
        ));
    }
    let size = if let Some(rva) = config {
        let at = location(state, rva, 4).ok_or("the load configuration is outside the image")?;
        let size = read32(image, at)?;
        contribution_bound(state, objects, layouts, rva, u64::from(size))?;
        location(state, rva, u64::from(size))
            .ok_or("the load configuration extends past the image")?;
        size
    } else {
        0
    };
    if let Some(flags) = state.dependent_load_flags {
        let field = if pe32 { 0x36 } else { 0x4e };
        let required = field as u32 + 2;
        if let Some(rva) = config.filter(|_| size >= required) {
            let at = location(state, rva, u64::from(required))
                .ok_or("the dependent-load field is outside the image")?;
            write(image, at + field, &flags.to_le_bytes())?;
        }
    }
    directory(image, headers, 10, config.unwrap_or(0), size)?;
    Ok(())
}
