//! Remove address records and lexical scopes owned by discarded code/data.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_pe_write_plan::Placement;

use super::{c13_subsection_at, checked_range};

pub(super) fn dead_relocations(
    object: &CoffObject<'_>,
    section: usize,
    placements: &[Placement],
) -> Result<Vec<usize>> {
    let mut dead = Vec::new();
    for relocation in object.relocs(section) {
        let symbol = object
            .symbols
            .get(relocation.symbol.index())
            .with_context(|| {
                format!(
                    "{}: debug relocation names symbol {} but the table has {}",
                    object.name,
                    relocation.symbol.get(),
                    object.symbols.len()
                )
            })?;
        if symbol.section_number > 0
            && placements
                .get(symbol.section_number as usize - 1)
                .context("debug symbol names a missing input section")?
                .dropped
        {
            dead.push(relocation.virtual_address as usize);
        }
    }
    dead.sort_unstable();
    dead.dedup();
    Ok(dead)
}

pub(super) fn prune(debug: &[u8], dead: &[usize]) -> Result<Vec<u8>> {
    if debug.get(..4) != Some(&4u32.to_le_bytes()) || dead.is_empty() {
        return Ok(debug.to_vec());
    }
    let intersects = |start, end| {
        dead.get(dead.partition_point(|&offset| offset < start))
            .is_some_and(|&offset| offset < end)
    };
    let mut out = debug[..4].to_vec();
    let mut at = 4;
    while at < debug.len() {
        let (kind, data, next) = c13_subsection_at(debug, at)?;
        let start = at + 8;
        if kind == 0xf2 && intersects(start, start + data.len()) {
            at = next; // Each line subsection describes one code contribution.
            continue;
        }
        let mut filtered = Vec::new();
        let payload = if kind == 0xf1 {
            let mut record_at = 0;
            let mut scopes: Vec<bool> = Vec::new();
            while record_at < data.len() {
                let len = bald_binary_read::read_u16_le(data, record_at)
                    .context("truncated CodeView symbol length")?
                    as usize
                    + 2;
                ensure!(len >= 4, "CodeView symbol is shorter than its header");
                let record = data
                    .get(checked_range(record_at, len, "CodeView symbol")?)
                    .context("truncated CodeView symbol")?;
                let kind = u16::from_le_bytes(record[2..4].try_into().unwrap());
                let mut drop = scopes.last().copied().unwrap_or(false)
                    || intersects(start + record_at, start + record_at + len);
                match kind {
                    0x1102 | 0x1103 | 0x110f | 0x1110 | 0x1132 | 0x1146 | 0x1147 | 0x114d
                    | 0x1155 | 0x1156 | 0x115d => scopes.push(drop),
                    0x0006 | 0x114e | 0x114f => {
                        drop |= scopes
                            .pop()
                            .context("unbalanced CodeView scope during GC")?
                    }
                    _ => {}
                }
                if !drop {
                    filtered.extend_from_slice(record);
                }
                record_at += len;
            }
            ensure!(scopes.is_empty(), "unclosed CodeView scope during GC");
            filtered.as_slice()
        } else {
            data
        };
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&u32::try_from(payload.len())?.to_le_bytes());
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        at = next;
    }
    Ok(out)
}
