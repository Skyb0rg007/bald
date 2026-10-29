//! GNU's same-width absolute-to-relative FDE encoding conversion.
use crate::augmentation::parse_cie;
use crate::{Entry, Format, records_in};
use anyhow::Result;
use bald_error::implementation::missing;

pub fn pc_fields(bytes: &[u8], word: usize, big: bool) -> Result<Vec<u64>> {
    let mut cies = Vec::new();
    let mut fields = Vec::new();
    for entry in records_in(bytes, big) {
        let Entry::Record(record) = entry? else {
            break;
        };
        if record.format() != Format::Dwarf32 {
            continue;
        }
        if record.is_cie() {
            cies.push((
                record.offset(),
                parse_cie(record.bytes(), word)?.absolute_at().is_some(),
            ));
        } else {
            let owner = (record.offset() + 4)
                .checked_sub(record.id() as usize)
                .ok_or_else(|| missing("FDE CIE pointer underflows"))?;
            if cies
                .binary_search_by_key(&owner, |&(offset, _)| offset)
                .is_ok_and(|index| cies[index].1)
            {
                fields.push((record.offset() + 8) as u64);
            }
        }
    }
    Ok(fields)
}
