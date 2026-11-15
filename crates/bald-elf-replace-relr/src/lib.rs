//! The packed relative relocations of a re-placed image (`.relr.dyn`,
//! `-z pack-relative-relocs`).
//!
//! The table says where the loader adds the load address, a bit for each
//! word after an address: nothing in it can be changed where it is. A
//! patch reads it whole, drops the places the changed objects had, adds
//! theirs now, and writes it again; a large program's is a few hundred
//! kilobytes. The value the loader adds to is in the word itself, which a
//! patch writes there. A relocation at an odd address cannot be packed
//! and stays in `.rela.dyn`, as a full link leaves it.

use bald_elf_replace_elf::{Rela, Writes, span};

/// A table's extent for its section header: address, offset and size.
pub type Extent = (u64, u64, u64);
use bald_elf_replace_image::Image;
use bald_elf_replace_state::State;
use bald_elf_types::{DT_RELR, DT_RELRSZ};

/// The places a table of 64-bit entries names, in its order.
pub fn decode(table: &[u8]) -> Option<Vec<u64>> {
    let (words, rest) = table.as_chunks::<8>();
    rest.is_empty().then_some(())?;
    let mut places = Vec::with_capacity(words.len() * 8);
    let mut next = None;
    for word in words.iter().map(|word| u64::from_le_bytes(*word)) {
        if word & 1 == 0 {
            places.push(word);
            next = Some(word.checked_add(8)?);
            continue;
        }
        // A bitmap follows an address: a bit for each of the 63 words after.
        let base: u64 = next?;
        let bits = word >> 1;
        places.extend((0..63).filter(|bit| bits >> bit & 1 == 1).map(|bit| base + 8 * bit));
        next = Some(base.checked_add(63 * 8)?);
    }
    Some(places)
}

/// The image's table as the loader finds it: its address and the places
/// it names. `None` where the image has none.
fn table(image: &Image<'_>) -> Result<Option<(u64, Vec<u64>)>, String> {
    let Some(dynamic) = image.dynamic.as_ref() else {
        return Ok(None);
    };
    let (Some((_, address)), Some((_, size))) = (dynamic.get(DT_RELR as u64), dynamic.get(DT_RELRSZ as u64)) else {
        return Ok(None);
    };
    let bytes = image.elf.offset_of(address).and_then(|offset| span(image.elf.data, offset, size));
    let places = bytes.and_then(decode).ok_or("the packed relocations are malformed")?;
    Ok(Some((address, places)))
}

/// Whether the image packs its relative relocations.
pub fn packed(image: &Image<'_>) -> bool {
    image.dynamic.as_ref().is_some_and(|dynamic| dynamic.get(DT_RELR as u64).is_some())
}

/// The image's packed relocations as records: each place, and the value
/// the image has there for the loader to add to.
pub fn relatives(image: &Image<'_>, kind: u32) -> Vec<Rela> {
    let places = table(image).ok().flatten().map(|(_, places)| places).unwrap_or_default();
    let value = |place: u64| {
        let word = image.elf.offset_of(place).and_then(|offset| span(image.elf.data, offset, 8))?;
        Some(i64::from_le_bytes(word.try_into().ok()?))
    };
    places.into_iter().filter_map(|place| Some(Rela { offset: place, sym: 0, kind, addend: value(place)? })).collect()
}

/// Where the file has the byte loaded at `address`: in the image, or in a
/// segment the patch that is being made adds.
fn offset(image: &Image<'_>, state: &State, address: u64) -> Option<u64> {
    let added = |area: &bald_elf_replace_state::Area| {
        address.checked_sub(area.vaddr).filter(|&within| within < area.capacity).map(|within| area.offset + within)
    };
    image.elf.offset_of(address).or_else(|| [state.code, state.rodata, state.data].iter().find_map(added))
}

/// The table without the places `gone` holds of and with those of the
/// relative ones of `new` that can be packed, written where `state` has
/// it; each new place's word holds its value. Returns the records of
/// `new` that stay in `.rela.dyn`, and the table's extent (address,
/// offset, size) for its section header; all of `new` and no extent where
/// the image has no such table.
pub fn rewrite(
    image: &Image<'_>,
    state: &mut State,
    gone: &dyn Fn(u64) -> bool,
    new: &[Rela],
    relative: u32,
    writes: &mut Writes,
) -> Result<(Vec<Rela>, Option<Extent>), String> {
    let Some((_, places)) = table(image)? else {
        return Ok((new.to_vec(), None));
    };
    let packs = |record: &&Rela| record.kind == relative && record.sym == 0 && record.offset & 1 == 0;
    let mut places: Vec<u64> = places.into_iter().filter(|&place| !gone(place)).collect();
    for record in new.iter().filter(packs) {
        let at = offset(image, state, record.offset).ok_or("a packed relocation is outside the file")?;
        writes.put(at, record.addend.to_le_bytes().to_vec());
        places.push(record.offset);
    }
    places.sort_unstable();
    places.dedup();
    let words = bald_elf_relr::encode_relr_words(&mut places, 8);
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = bytes.len() as u64;
    if size > state.relr.capacity {
        return Err("the packed relocations' room is full".into());
    }
    let dynamic = image.dynamic.as_ref().ok_or("the image has no .dynamic")?;
    for (tag, value) in [(DT_RELR, state.relr.vaddr), (DT_RELRSZ, size)] {
        let (at, _) = dynamic.get(tag as u64).ok_or("a dynamic entry is missing")?;
        writes.put(at + 8, value.to_le_bytes().to_vec());
    }
    state.relr.used = size;
    writes.put(state.relr.offset, bytes);
    Ok((
        new.iter().filter(|record| !packs(record)).copied().collect(),
        Some((state.relr.vaddr, state.relr.offset, size)),
    ))
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn a_table_decodes_to_the_places_it_was_made_of() {
        let mut places: Vec<u64> = vec![0x1000, 0x1008, 0x1018, 0x1200, 0x1208, 0x3000, 0x3002, 0x9ff8];
        places.extend((0..200).map(|n| 0x2_0000 + 16 * n));
        places.sort_unstable();
        let words = bald_elf_relr::encode_relr_words(&mut places.clone(), 8);
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(decode(&bytes), Some(places));
        // A bitmap with no address before it, and a ragged table.
        assert_eq!(decode(&3u64.to_le_bytes()), None);
        assert_eq!(decode(&[0; 7]), None);
    }
}
