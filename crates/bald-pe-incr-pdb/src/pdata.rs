//! A re-placed object's `.pdata` contributions. Its records join the sorted
//! exception table, so each `.pdata` section's contribution starts at its
//! first record's place there, with the section's size, as a fresh link
//! records the section where it placed it.
use bald_coff::CoffObject;
use bald_pdb_model::Contribution;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;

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
    let begins: Vec<u32> = table
        .chunks_exact(record)
        .map(|r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
        .collect();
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
