//! Per-object PE symbol-address work, retained independently of code bodies.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_write_plan::{Def, NO_RVA};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use bald_relink_reuse::{Key, Session};
pub enum Definition<'a> {
    Input(&'a [u8], Def, usize),
    /// A definition in a COMDAT that /OPT:REF collected: never chosen,
    /// but still a duplicate of any other definition.
    Collected(&'a [u8]),
    Absolute(&'a [u8], u64, usize),
    Section(&'a [u8]),
    Error(anyhow::Error),
}

fn fresh<'a, const EMPTY: bool>(
    object_index: usize,
    object: &'a CoffObject<'a>,
    prepared: &Prepared<'a>,
) -> (Vec<u64>, Vec<Definition<'a>>) {
    let mut local = vec![NO_RVA; object.symbols.len()];
    let mut events = Vec::new();
    for (symbol_index, symbol) in object.symbols.iter().enumerate() {
        if symbol.section_number <= 0 {
            if symbol.section_number == 0
                && symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_SECTION
            {
                events.push(Definition::Section(object.symbol_name(symbol)));
            }
            if symbol.section_number == IMAGE_SYM_ABSOLUTE
                && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            {
                events.push(Definition::Absolute(
                    object.symbol_name(symbol),
                    u64::from(symbol.value),
                    symbol_index,
                ));
            }
            continue;
        }
        let section_index = symbol.section_number as usize - 1;
        let Some(placement) = prepared.placements[object_index].get(section_index) else {
            events.push(Definition::Error(anyhow::anyhow!(
                "{}: symbol {symbol_index} names section {} but the object has {}",
                object.name,
                symbol.section_number,
                prepared.placements[object_index].len()
            )));
            break;
        };
        if placement.dropped {
            if placement.collected && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                events.push(Definition::Collected(object.symbol_name(symbol)));
            }
            continue;
        }
        // An output section with no storage is omitted from the image. Its
        // symbols have no address; unused empty contributions remain legal.
        if EMPTY && prepared.outsecs[placement.out.index()].size == 0 {
            continue;
        }
        let rva = prepared.outsecs[placement.out.index()].rva + placement.off + symbol.value as u64;
        local[symbol_index] = rva;
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
            events.push(Definition::Input(
                object.symbol_name(symbol),
                Def::from_input(rva, placement.out, object_index, symbol_index),
                symbol_index,
            ));
        }
    }
    (local, events)
}
fn key(index: usize, o: &CoffObject<'_>, p: &Prepared<'_>) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(b"pe-symbol-events-v3");
    k.word(index as u64);
    k.bytes(o.name.as_bytes());
    k.word(o.symbols.len() as u64);
    for s in &o.symbols {
        k.bytes(o.symbol_name(s));
        k.word(s.value as u64);
        k.word(s.section_number as u64);
        k.word(s.storage_class as u64);
    }
    k.word(p.placements[index].len() as u64);
    for pl in &p.placements[index] {
        k.word(pl.dropped as u64);
        k.word(pl.collected as u64);
        k.word(pl.out.index() as u64);
        k.word(pl.off);
        if !pl.dropped {
            k.word(p.outsecs[pl.out.index()].rva);
        }
    }
    k.finish()
}
type Rows = (Vec<u64>, Vec<(u8, usize, usize, u64)>);
fn decode<'a>(
    bytes: &[u8],
    index: usize,
    o: &'a CoffObject<'a>,
    p: &Prepared<'a>,
) -> Option<(Vec<u64>, Vec<Definition<'a>>)> {
    let (local, rows): Rows = serde_json::from_slice(bytes).ok()?;
    if local.len() != o.symbols.len() {
        return None;
    }
    let mut events = Vec::new();
    for (kind, si, out, value) in rows {
        let s = o.symbols.get(si)?;
        let name = o.symbol_name(s);
        events.push(match kind {
            0 => {
                p.outsecs.get(out)?;
                Definition::Input(
                    name,
                    Def::from_input(value, OutputSectionId::from_usize_unchecked(out), index, si),
                    si,
                )
            }
            1 => Definition::Collected(name),
            2 => Definition::Absolute(name, value, si),
            3 => Definition::Section(name),
            _ => return None,
        });
    }
    Some((local, events))
}
pub fn events<'a>(
    session: Option<&Session>,
    index: usize,
    o: &'a CoffObject<'a>,
    p: &Prepared<'a>,
) -> (Vec<u64>, Vec<Definition<'a>>) {
    let key = session.map(|_| key(index, o, p));
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan("symbol-addresses", key)
        && let Some(result) = decode(&bytes, index, o, p)
    {
        session.accept_plan("symbol-addresses", key, bytes);
        return result;
    }
    // Omitted outputs are uncommon. Keep their validation out of the normal
    // per-symbol loop; the section list is much smaller than a symbol table.
    let result = if p.outsecs.iter().any(|section| section.size == 0) {
        fresh::<true>(index, o, p)
    } else {
        fresh::<false>(index, o, p)
    };
    if let Some((session, key)) = session.zip(key) {
        let names: std::collections::HashMap<_, _> = o
            .symbols
            .iter()
            .enumerate()
            .map(|(i, s)| (o.symbol_name(s), i))
            .collect();
        let rows: Option<Vec<_>> = result
            .1
            .iter()
            .map(|e| match e {
                Definition::Input(_, d, si) => Some((0, *si, d.out.index(), d.rva)),
                Definition::Collected(name) => Some((1, *names.get(name)?, 0, 0)),
                Definition::Absolute(_, value, si) => Some((2, *si, 0, *value)),
                Definition::Section(name) => Some((3, *names.get(name)?, 0, 0)),
                Definition::Error(_) => None,
            })
            .collect();
        if let Some(rows) = rows
            && let Ok(bytes) = serde_json::to_vec(&(&result.0, rows))
        {
            session.record(key, &bytes);
        }
    }
    result
}
