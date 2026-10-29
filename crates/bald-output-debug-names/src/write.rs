use super::{Attr, Index};
use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_error::implementation::integer_context as int_context;
use hashbrown::HashTable;
use rustc_hash::FxHasher;
use std::hash::{Hash, Hasher};

type Schema = (u64, Vec<(u64, u64)>);

fn leb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        out.push(byte | if value == 0 { 0 } else { 128 });
        if value == 0 {
            break;
        }
    }
}
fn leb_size(value: u64) -> usize {
    ((64 - value.leading_zeros()).max(1) as usize).div_ceil(7)
}
fn field_size(attr: &Attr) -> Result<usize> {
    Ok(match attr.form {
        0x0b | 0x11 => 1,
        0x05 | 0x12 => 2,
        0x06 | 0x13 => 4,
        0x07 | 0x14 => 8,
        0x0f => leb_size(attr.value),
        0x19 => 0,
        _ => bail!("unsupported .debug_names output form"),
    })
}
fn field(out: &mut Vec<u8>, attr: &Attr, value: u64, endian: Endian) -> Result<()> {
    match attr.form {
        0x0b | 0x11 => out.push(
            u8::try_from(value).map_err(|e| int_context(e, ".debug_names value exceeds u8"))?,
        ),
        0x05 | 0x12 => out.extend_from_slice(&endian.bytes16(
            u16::try_from(value).map_err(|e| int_context(e, ".debug_names value exceeds u16"))?,
        )),
        0x06 | 0x13 => out.extend_from_slice(&endian.bytes32(
            u32::try_from(value).map_err(|e| int_context(e, ".debug_names value exceeds u32"))?,
        )),
        0x07 | 0x14 => out.extend_from_slice(&endian.bytes64(value)),
        0x0f => leb(out, value),
        0x19 => {}
        _ => bail!("unsupported .debug_names output form"),
    }
    Ok(())
}

fn shape_hash(shape: &Schema) -> u64 {
    let mut hash = FxHasher::default();
    shape.hash(&mut hash);
    hash.finish()
}

pub(super) fn index(mut index: Index<'_>, endian: Endian) -> Result<Vec<u8>> {
    let cu_count = u32::try_from(index.units.len())
        .map_err(|e| int_context(e, "too many .debug_names compilation units"))?;
    let cu_form = if cu_count > 65535 {
        0x06
    } else if cu_count > 255 {
        0x05
    } else {
        0x0b
    };
    let mut codes = Vec::with_capacity(index.entries.len());
    let mut schemas: Vec<Schema> = Vec::new();
    let mut by_schema: HashTable<usize> = HashTable::new();
    let mut shape: Schema = (0, Vec::new());
    for entry in &mut index.entries {
        let cu = entry
            .attrs
            .iter()
            .position(|attr| attr.index == 1)
            .context("missing .debug_names CU")?;
        let mut attr = entry.attrs.remove(cu);
        attr.form = cu_form;
        entry.attrs.push(attr);
        // Reuse one lookup key. Only a new abbreviation allocates a shape;
        // the hash index retains its encounter-order ID, not another copy.
        shape.0 = entry.tag;
        shape.1.clear();
        shape
            .1
            .extend(entry.attrs.iter().map(|a| (a.index, a.form)));
        let hash = shape_hash(&shape);
        let code = if let Some(&id) = by_schema.find(hash, |&id| schemas[id] == shape) {
            id as u64 + 1
        } else {
            let id = schemas.len();
            schemas.push(shape.clone());
            by_schema.insert_unique(hash, id, |&id| shape_hash(&schemas[id]));
            id as u64 + 1
        };
        codes.push(code);
    }
    let mut abbreviations = Vec::new();
    for (i, (tag, attrs)) in schemas.iter().enumerate() {
        leb(&mut abbreviations, i as u64 + 1);
        leb(&mut abbreviations, *tag);
        for &(index, form) in attrs {
            leb(&mut abbreviations, index);
            leb(&mut abbreviations, form);
        }
        abbreviations.extend_from_slice(&[0, 0]);
    }
    abbreviations.push(0);
    let name_count = u32::try_from(index.names.len())
        .map_err(|e| int_context(e, "too many .debug_names names"))?;
    let buckets = name_count
        .checked_next_power_of_two()
        .context("too many .debug_names buckets")?;
    // Bucket count is a nonzero power of two; mask rather than divide in the sort.
    let bucket_mask = buckets - 1;
    let mut order: Vec<usize> = (0..index.names.len()).collect();
    // Names have been coalesced by byte spelling, so this key is total.
    order.sort_unstable_by(|&a, &b| {
        let a = &index.names[a];
        let b = &index.names[b];
        (a.hash & bucket_mask, a.hash, a.bytes).cmp(&(b.hash & bucket_mask, b.hash, b.bytes))
    });
    let mut size = 0usize;
    let mut offsets = vec![None; index.entries.len()];
    let mut lists = Vec::with_capacity(index.names.len());
    for &name in &order {
        lists.push(
            u32::try_from(size)
                .map_err(|e| int_context(e, ".debug_names entry pool exceeds DWARF32"))?,
        );
        for &id in &index.names[name].entries {
            offsets[id].get_or_insert(
                u32::try_from(size).map_err(|error| {
                    int_context(error, ".debug_names entry pool exceeds DWARF32")
                })?,
            );
            size = size
                .checked_add(leb_size(codes[id]))
                .context(".debug_names entry pool overflows")?;
            for attr in &index.entries[id].attrs {
                size = size
                    .checked_add(field_size(attr)?)
                    .context(".debug_names entry pool overflows")?;
            }
        }
        size = size
            .checked_add(1)
            .context(".debug_names entry pool overflows")?;
    }
    u32::try_from(size).map_err(|e| int_context(e, ".debug_names entry pool exceeds DWARF32"))?;
    // The entry preflight gives the final pool size. Allocate the complete
    // contribution once and emit entries there, avoiding a separate pool
    // allocation, its copy, and growth copies of the header/table buffer.
    let capacity = 36usize
        .checked_add(index.augmentation.len())
        .and_then(|n| n.checked_add(index.units.len().checked_mul(4)?))
        .and_then(|n| n.checked_add((buckets as usize).checked_mul(4)?))
        .and_then(|n| n.checked_add(index.names.len().checked_mul(12)?))
        .and_then(|n| n.checked_add(abbreviations.len()))
        .and_then(|n| n.checked_add(size))
        .and_then(|n| n.checked_add(3))
        .context("merged .debug_names exceeds DWARF32")?
        & !3;
    let mut out = Vec::with_capacity(capacity);
    out.resize(4, 0);
    out.extend_from_slice(&endian.bytes16(5));
    out.extend_from_slice(&[0, 0]);
    for word in [
        cu_count,
        0,
        0,
        buckets,
        name_count,
        u32::try_from(abbreviations.len())
            .map_err(|e| int_context(e, ".debug_names abbreviation table exceeds u32"))?,
        u32::try_from(index.augmentation.len())
            .map_err(|e| int_context(e, ".debug_names augmentation exceeds u32"))?,
    ] {
        out.extend_from_slice(&endian.bytes32(word));
    }
    out.extend_from_slice(&index.augmentation);
    for offset in index.units {
        out.extend_from_slice(&endian.bytes32(offset));
    }
    let mut starts = vec![0u32; buckets as usize];
    for (row, &name) in order.iter().enumerate() {
        let bucket = (index.names[name].hash & bucket_mask) as usize;
        if starts[bucket] == 0 {
            starts[bucket] = row as u32 + 1;
        }
    }
    for start in starts {
        out.extend_from_slice(&endian.bytes32(start));
    }
    for &name in &order {
        out.extend_from_slice(&endian.bytes32(index.names[name].hash));
    }
    for &name in &order {
        out.extend_from_slice(&endian.bytes32(index.names[name].string));
    }
    for offset in lists {
        out.extend_from_slice(&endian.bytes32(offset));
    }
    out.extend_from_slice(&abbreviations);
    for &name in &order {
        for &id in &index.names[name].entries {
            let entry = &index.entries[id];
            leb(&mut out, codes[id]);
            for attr in &entry.attrs {
                let value = if attr.index == 4 && attr.form == 0x13 {
                    let parent = entry.parent.context("missing .debug_names parent")?;
                    u64::from(offsets[parent].context("unwritten .debug_names parent")?)
                } else {
                    attr.value
                };
                field(&mut out, attr, value, endian)?;
            }
        }
        out.push(0);
    }
    out.resize(out.len().next_multiple_of(4), 0);
    debug_assert_eq!(out.len(), capacity);
    let length = u32::try_from(out.len() - 4)
        .map_err(|e| int_context(e, "merged .debug_names exceeds DWARF32"))?;
    out[..4].copy_from_slice(&endian.bytes32(length));
    Ok(out)
}

#[cfg(test)]
mod tests;
