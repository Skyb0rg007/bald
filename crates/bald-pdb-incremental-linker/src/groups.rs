//! Merge changed COFF groups through an index, without rescanning every record.

use crate::{S_COFFGROUP, S_SECTION, group_of, kind};
use anyhow::Result;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_codeview_types::u16_at;
use bald_pdb_model::CoffGroup;
use std::{borrow::Cow, collections::BTreeMap};

type Key = (u16, Vec<u8>, u32);

pub fn merge(records: &mut Vec<Cow<'_, [u8]>>, groups: &[CoffGroup]) -> Result<()> {
    if groups.len() <= 16 {
        for group in groups {
            merge_group(records, group)?;
        }
        return Ok(());
    }
    let mut index = BTreeMap::<Key, (usize, usize)>::new();
    let mut sections = BTreeMap::new();
    // The first matching record is updated; the last lesser record determines
    // an insertion point. Retain both facts even for noncanonical input order.
    for (i, record) in records.iter().enumerate() {
        match kind(record) {
            S_SECTION => {
                sections.insert(u16_at(record, 4)?, i + 1);
            }
            S_COFFGROUP => {
                let (section, name, chars, _, _) = group_of(record)?;
                let key = (section, name.to_vec(), chars);
                index.entry(key).and_modify(|(_, anchor)| *anchor = i + 1).or_insert((i, i + 1));
            }
            _ => {}
        }
    }
    let mut last_section = None;
    let mut last = 0;
    for ((section, _, _), (_, at)) in &mut index {
        if last_section != Some(*section) {
            last_section = Some(*section);
            last = sections.get(section).copied().unwrap_or(0);
        }
        last = last.max(*at);
        *at = last;
    }
    let mut pending = BTreeMap::<Key, CoffGroup>::new();
    for group in groups {
        let key = (group.section, group.name.clone(), group.characteristics);
        if let Some(&(at, _)) = index.get(&key) {
            let (_, _, _, offset, size) = group_of(&records[at])?;
            let start = offset.min(group.offset);
            let end = (offset + size).max(group.offset + group.size);
            if start != offset || end - start != size {
                let record = records[at].to_mut();
                Le::put_at::<u32>(record, 12, start);
                Le::put_at::<u32>(record, 4, end - start);
            }
        } else {
            pending
                .entry(key)
                .and_modify(|old| {
                    let end = (old.offset + old.size).max(group.offset + group.size);
                    old.offset = old.offset.min(group.offset);
                    old.size = end - old.offset;
                })
                .or_insert_with(|| group.clone());
        }
    }
    let mut insertions = BTreeMap::<usize, Vec<Vec<u8>>>::new();
    for (key, group) in pending {
        let at = index
            .range(..key.clone())
            .next_back()
            .filter(|(previous, _)| previous.0 == key.0)
            .map(|(_, &(_, at))| at)
            .or_else(|| sections.get(&key.0).copied());
        if let Some(at) = at {
            let mut record = Vec::new();
            bald_pdb_linker::group_record(&mut record, &group)?;
            insertions.entry(at).or_default().push(record);
        }
    }
    if !insertions.is_empty() {
        let extra: usize = insertions.values().map(Vec::len).sum();
        let mut merged = Vec::with_capacity(records.len() + extra);
        for (i, record) in records.drain(..).enumerate() {
            if let Some(added) = insertions.remove(&i) {
                merged.extend(added.into_iter().map(Cow::Owned));
            }
            merged.push(record);
        }
        // The only remaining insertion point is after the final old record.
        for added in insertions.into_values() {
            merged.extend(added.into_iter().map(Cow::Owned));
        }
        *records = merged;
    }
    Ok(())
}

fn merge_group(records: &mut Vec<Cow<'_, [u8]>>, group: &CoffGroup) -> Result<()> {
    let key = (group.name.as_slice(), group.characteristics);
    let mut insert = None;
    for (i, record) in records.iter_mut().enumerate() {
        match kind(record) {
            S_SECTION if u16_at(record, 4)? == group.section => insert = Some(i + 1),
            S_COFFGROUP => {
                let (section, name, characteristics, offset, size) = group_of(record)?;
                if section != group.section {
                    continue;
                }
                if (name, characteristics) == key {
                    let start = offset.min(group.offset);
                    let end = (offset + size).max(group.offset + group.size);
                    if start != offset || end - start != size {
                        let record = record.to_mut();
                        Le::put_at::<u32>(record, 12, start);
                        Le::put_at::<u32>(record, 4, end - start);
                    }
                    return Ok(());
                }
                if (name, characteristics) < key {
                    insert = Some(i + 1);
                }
            }
            _ => {}
        }
    }
    if let Some(at) = insert {
        let mut record = Vec::new();
        bald_pdb_linker::group_record(&mut record, group)?;
        records.insert(at, Cow::Owned(record));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
