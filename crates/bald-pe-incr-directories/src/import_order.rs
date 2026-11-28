//! GNU import groups follow their provider archives, without moving IAT slots.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::{headers::Headers, imports::Directory};

pub fn reorder(
    state: &State<'_>,
    image: &Image<'_>,
    headers: &Headers,
    directory: &mut Directory,
    base: u64,
    old_count: usize,
) -> Result<(), String> {
    let rows = directory.size as usize / 20 - 1;
    let mut names = Vec::with_capacity(rows);
    for (index, row) in directory.bytes[..rows * 20].as_chunks::<20>().0.iter().enumerate() {
        let rva = u64::from(Le::get_at::<u32>(row, 12));
        let name = if index < old_count {
            crate::retire::string(image, headers, rva)?
        } else {
            let start = usize::try_from(rva.checked_sub(base).ok_or("invalid new DLL name")?)
                .map_err(|_| "invalid DLL offset")?;
            let bytes = directory.bytes.get(start..).ok_or("invalid DLL name")?;
            bytes[..bytes.iter().position(|&b| b == 0).ok_or("unterminated DLL name")?].to_vec()
        };
        names.push(name);
    }
    // Adding names to a DLL already loaded cannot change DLL initialization order.
    if names[old_count..].iter().all(|new| names[..old_count].iter().any(|old| old.eq_ignore_ascii_case(new))) {
        return Ok(());
    }
    let mut ordered = Vec::with_capacity(rows);
    for (index, name) in names.iter().enumerate() {
        let mut source = None;
        for spec in &state.importable.specs {
            if spec.dll.eq_ignore_ascii_case(name) {
                if source.is_some_and(|library| library != &spec.library) {
                    return Err("a DLL has multiple possible archive positions".into());
                }
                source = Some(&spec.library);
            }
        }
        let source = source.ok_or("a DLL has no recorded archive provider")?;
        let rank =
            state.archives.iter().position(|(path, _)| path == source).ok_or("a DLL archive has no input position")?;
        ordered.push((rank, index));
    }
    // A previous discovery order inconsistent with archive order needs the full walk.
    if ordered[..old_count].windows(2).any(|pair| pair[0].0 > pair[1].0) {
        return Err("DLL discovery does not follow archive input order".into());
    }
    ordered.sort_by_key(|&(rank, _)| rank);
    let descriptors = directory.bytes[..rows * 20].to_vec();
    for (at, (_, from)) in ordered.into_iter().enumerate() {
        directory.bytes[at * 20..at * 20 + 20].copy_from_slice(&descriptors[from * 20..from * 20 + 20]);
    }
    Ok(())
}
