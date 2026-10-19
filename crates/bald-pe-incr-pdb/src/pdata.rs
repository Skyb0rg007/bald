//! A re-placed object's `.pdata` contributions. Its records join the sorted
//! exception table, so each `.pdata` section's contribution starts at its
//! first record's place there, with the section's size, as a fresh link
//! records the section where it placed it.
use bald_coff::CoffObject;
use bald_pdb_model::Contribution;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::{DIRECTORY_EXCEPTION, Headers};

pub fn contributions(
    state: &State,
    image: &Image<'_>,
    object: &CoffObject<'_>,
    layout: &Layout,
    numbers: &[u16],
    module: u16,
) -> Vec<Contribution> {
    let Some((out, used)) = state.pdata else {
        return Vec::new();
    };
    let o = &state.outputs[out as usize];
    let (Some(table), Some(&section)) = (
        image.read(o.file_off as usize, used as usize),
        numbers.get(out as usize),
    ) else {
        return Vec::new();
    };
    let record = state.pdata_record();
    let begins: Vec<u32> = table.chunks_exact(record).map(begin).collect();
    let mut out = Vec::new();
    for &si in &layout.pdata {
        let header = &object.sections[si];
        // The first record's function: what its BeginAddress relocates to.
        let first = object
            .relocs(si)
            .find(|r| r.virtual_address == 0)
            .and_then(|r| {
                let rva = *layout.actual.get(r.symbol.index())?;
                let addend = object.section_data(header).get(..4)?;
                let addend = u32::from_le_bytes(addend.try_into().ok()?);
                u32::try_from(rva).ok()?.checked_add(addend)
            });
        let Some(at) = first.and_then(|begin| begins.binary_search(&begin).ok()) else {
            continue;
        };
        if section == 0 || header.size_of_raw_data == 0 {
            continue;
        }
        out.push(Contribution {
            module,
            section,
            offset: (at * record) as u32,
            size: header.size_of_raw_data,
            characteristics: header.characteristics,
            data_crc: bald_pdb_model::data_crc(
                object.data,
                header.pointer_to_raw_data,
                header.size_of_raw_data,
            ),
        });
    }
    out
}

fn begin(record: &[u8]) -> u32 {
    u32::from_le_bytes([record[0], record[1], record[2], record[3]])
}

/// Where the records of the objects a patch kept sit in the re-sorted
/// exception table, when records before them came, went or moved: the table's
/// section number and (old offset, new offset) for each record that moved,
/// by old offset. Kept objects' functions keep their addresses, so each
/// record is found again by its BeginAddress.
pub fn moved(
    state: &State,
    headers: &Headers,
    image: &Image<'_>,
    numbers: &[u16],
) -> Option<(u16, Vec<(u32, u32)>)> {
    let (out, used) = state.pdata?;
    let section = *numbers.get(out as usize)?;
    let o = &state.outputs[out as usize];
    let at = headers.directory_at(DIRECTORY_EXCEPTION);
    let directory = image.base().get(at..at + 8)?;
    let (rva, old_used) = (begin(directory), begin(&directory[4..]));
    if section == 0 || u64::from(rva) != o.rva {
        return None;
    }
    let start = o.file_off as usize;
    let old = image.base().get(start..start + old_used as usize)?;
    let new = image.read(start, used as usize)?;
    let record = state.pdata_record();
    let begins: Vec<u32> = new.chunks_exact(record).map(begin).collect();
    let moved: Vec<(u32, u32)> = old
        .chunks_exact(record)
        .enumerate()
        .filter_map(|(i, r)| {
            let j = begins.binary_search(&begin(r)).ok()?;
            (i != j).then_some(((i * record) as u32, (j * record) as u32))
        })
        .collect();
    (!moved.is_empty()).then_some((section, moved))
}
