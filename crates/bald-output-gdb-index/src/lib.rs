//! `--gdb-index`: build the `.gdb_index` section gdb reads instead of
//! scanning every compilation unit's DWARF at startup.
//!
//! The index is built from the FINISHED image rather than from the input
//! sections. That is the whole trick: in the written file every DWARF
//! relocation has already been applied, so a compilation unit's `DW_AT_low_pc`
//! is the address it will have at run time and a pubnames unit's
//! `debug_info_offset` already points at that unit's place in the merged
//! `.debug_info`. lld and gold resolve those relocations themselves while
//! reading the inputs; reading the output instead means the reader is a
//! plain DWARF reader with no relocation machinery in it at all.
//!
//! The symbol table comes from `.debug_gnu_pubnames`/`.debug_gnu_pubtypes`,
//! which is what `-ggnu-pubnames` emits. Gold also supports discovering names
//! directly from DIEs. A partial symbol index suppresses GDB's normal DWARF
//! lookup, so callers must check coverage before publishing one.

use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::{Reader, short};
use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
use bald_output_gdb_inputs::InputPubs;
use bald_output_gdb_symbols::table;
use bald_output_gdb_units::{DebugSections, Unit, units};
use rayon::prelude::*;
pub mod coverage;

/// An encoded pubnames unit and, for an input unit, its relocated unit offset.
type PubUnit<'a> = (&'a [u8], Option<u64>);

// Unit lengths let workers decode names independently without splitting a
// string or changing the encounter order used by the symbol table.
/// Split an output GNU pubnames section into complete encoded contributions.
pub fn read_pubs(section: &[u8], endian: Endian) -> Result<Vec<PubUnit<'_>>> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while section.len().saturating_sub(start) >= 14 {
        let mut reader = Reader::at(section, start)?.with_endian(endian);
        let length = reader.u32()?;
        let length = if length == u32::MAX {
            reader.u64()?
        } else if length >= 0xffff_fff0 {
            bail!("malformed DWARF: reserved pubnames unit length");
        } else {
            u64::from(length)
        };
        if length == 0 {
            break;
        }
        let end = reader
            .bytes
            .position()
            .checked_add(
                usize::try_from(length)
                    .map_err(|error| int_context(error, "DWARF pubnames unit length exceeds usize"))?,
            )
            .ok_or_else(short)?;
        chunks.push((
            section.get(start..end).context("malformed DWARF: pubnames unit extends past the end of its section")?,
            None,
        ));
        start = end;
    }
    Ok(chunks)
}

/// Build the `.gdb_index` payload, or `None` when there is no DWARF to index.
pub fn build(sections: &DebugSections<'_>, input_pubs: Option<&InputPubs<'_>>) -> Result<Option<Vec<u8>>> {
    Ok(prepare(sections, input_pubs, &|_| {})?.map(Index::into_vec))
}

/// A planned `.gdb_index`: its exact size is known, and [`Index::write`]
/// serializes it into any buffer of that size.
pub struct Index<'a> {
    /// The header and the unit tables, already serialized.
    units: Vec<u8>,
    address_batches: Vec<Vec<(u64, u64, u32)>>,
    symbols: Vec<(&'a [u8], bald_output_gdb_cu_vector::CuVector)>,
    plan: table::Plan,
    sym_offset: usize,
    pool_offset: usize,
    size: usize,
    main: Option<(u32, Vec<u8>)>,
}

impl Index<'_> {
    pub fn len(&self) -> usize {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub fn into_vec(self) -> Vec<u8> {
        let mut out = vec![0u8; self.size];
        self.write(&mut out);
        out
    }

    /// GDB version 9 records the source-language entry point. A nonempty
    /// version-7 symbol table otherwise hides DW_AT_main_subprogram from
    /// GDB's startup scan and makes Rust `start` break in its C main shim.
    /// Keep the existing version-7 encoding for indexes without this shortcut.
    pub fn with_main(mut self, language: u32, name: &[u8]) -> Result<Self> {
        anyhow::ensure!(self.main.is_none(), ".gdb_index main shortcut already assigned");
        u32::try_from(self.plan.pool_size()).map_err(|e| int_context(e, ".gdb_index main name offset exceeds u32"))?;
        self.sym_offset = self.sym_offset.checked_add(4).context("GDB shortcut offset overflow")?;
        self.pool_offset = self.pool_offset.checked_add(12).context("GDB shortcut offset overflow")?;
        self.size =
            self.size.checked_add(13).and_then(|n| n.checked_add(name.len())).context("GDB main name size overflow")?;
        u32::try_from(self.size).map_err(|e| int_context(e, ".gdb_index size exceeds u32"))?;
        self.units.splice(24..24, [0; 4]);
        for (slot, value) in self.units[..24].as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let previous = u32::from_le_bytes(*value);
            let next = if slot == 0 { 9 } else { previous.checked_add(4).context("GDB header offset overflow")? };
            value.copy_from_slice(&next.to_le_bytes());
        }
        // Header field5 is now the shortcut offset, field6 the constant pool.
        self.units[20..24].copy_from_slice(&u32::try_from(self.pool_offset - 8)?.to_le_bytes());
        self.units[24..28].copy_from_slice(&u32::try_from(self.pool_offset)?.to_le_bytes());
        self.main = Some((language, name.to_vec()));
        Ok(self)
    }

    /// Serialize into `out`, exactly [`Self::len`] bytes, whatever it held.
    pub fn write(self, out: &mut [u8]) {
        let Index { units, address_batches, symbols, plan, sym_offset, pool_offset, size, main } = self;
        assert_eq!(out.len(), size, ".gdb_index buffer has the wrong size");
        let (units_out, rest) = out.split_at_mut(units.len());
        units_out.copy_from_slice(&units);
        let (addresses_out, rest) = rest.split_at_mut(sym_offset - units.len());
        let (table_out, rest) = rest.split_at_mut(plan.table_size() * 8);
        let pool_out = if let Some((language, name)) = &main {
            let (shortcut, rest) = rest.split_at_mut(8);
            shortcut[..4].copy_from_slice(&language.to_le_bytes());
            shortcut[4..].copy_from_slice(&(plan.pool_size() as u32).to_le_bytes());
            let (pool, tail) = rest.split_at_mut(plan.pool_size());
            tail[..name.len()].copy_from_slice(name);
            tail[name.len()] = 0;
            pool
        } else {
            debug_assert_eq!(pool_offset - sym_offset, table_out.len());
            rest
        };
        let mut address_parts = Vec::with_capacity(address_batches.len());
        let mut remaining = addresses_out;
        for batch in &address_batches {
            let (part, rest) = std::mem::take(&mut remaining).split_at_mut(batch.len() * 20);
            address_parts.push((part, batch));
            remaining = rest;
        }
        rayon::join(
            || {
                address_parts.into_par_iter().for_each(|(part, batch)| {
                    for (entry, (low, high, cu)) in part.as_chunks_mut::<20>().0.iter_mut().zip(batch) {
                        entry[..8].copy_from_slice(&low.to_le_bytes());
                        entry[8..16].copy_from_slice(&high.to_le_bytes());
                        entry[16..].copy_from_slice(&cu.to_le_bytes());
                    }
                })
            },
            || table::write(&plan, &symbols, table_out, pool_out),
        );
        // Long CU vectors live on the heap; freeing a few million of them on
        // the returning thread took 5 ms of libmergedlo debug's serial tail.
        symbols.into_par_iter().with_min_len(4096).for_each(drop);
    }
}

/// Plan the `.gdb_index`, or `None` when there is no DWARF to index.
/// `size_hint` learns lower bounds of the index size as they become known,
/// ending with the exact size, so the caller can prepare the output pages
/// the index will be written to.
pub fn prepare<'a>(
    sections: &DebugSections<'a>,
    input_pubs: Option<&InputPubs<'a>>,
    size_hint: &(dyn Fn(usize) + Sync),
) -> Result<Option<Index<'a>>> {
    prepare_reusing(sections, input_pubs, size_hint, None)
}
/// Reuse per-unit analysis when the complete serialized index changes.
pub fn prepare_reusing<'a>(
    sections: &DebugSections<'a>,
    input_pubs: Option<&InputPubs<'a>>,
    size_hint: &(dyn Fn(usize) + Sync),
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<Option<Index<'a>>> {
    if sections.info.is_empty() {
        return Ok(None);
    }
    let (info_units, type_units) =
        rayon::join(|| units(sections.info, false, sections.endian), || units(sections.types, true, sections.endian));
    let info_units = info_units?;
    let type_units = type_units?;

    // Compilation units first, then type units: a CU vector's index counts
    // them in that order.
    let mut cus: Vec<&Unit> = Vec::new();
    let mut tus: Vec<(&Unit, bool)> = Vec::new();
    for unit in &info_units {
        if unit.type_signature.is_some() {
            tus.push((unit, false));
        } else {
            cus.push(unit);
        }
    }
    for unit in &type_units {
        tus.push((unit, true));
    }

    // The symbol table. A name can come from several units, and each
    // occurrence contributes one CU vector entry.
    let unit_index: rustc_hash::FxHashMap<u64, u32> = cus
        .iter()
        .enumerate()
        .map(|(i, u)| {
            Ok((
                u.offset,
                u32::try_from(i)
                    .map_err(|error| int_context(error, ".gdb_index compilation-unit index exceeds u32"))?,
            ))
        })
        .collect::<Result<_>>()?;
    let type_index: rustc_hash::FxHashMap<u64, u32> = tus
        .iter()
        .enumerate()
        .filter(|(_, (_, from_types))| !from_types)
        .map(|(i, (u, _))| {
            let index = cus.len().checked_add(i).context(".gdb_index type-unit index overflows usize")?;
            Ok((
                u.offset,
                u32::try_from(index).map_err(|error| int_context(error, ".gdb_index type-unit index exceeds u32"))?,
            ))
        })
        .collect::<Result<_>>()?;
    // Unit range decoding and the symbol table are independent. Range work is
    // parallel per compilation unit; indexed collect and the final flatten
    // preserve the exact CU order used by the serialized table.
    let (address_batches, symbols) = rayon::join(
        || {
            cus.par_iter()
                .enumerate()
                .map(|(i, unit)| -> Result<Vec<(u64, u64, u32)>> {
                    let merged = bald_output_gdb_units::reuse::ranges(sections, unit, reuse)?;
                    let cu = u32::try_from(i)
                        .map_err(|error| int_context(error, ".gdb_index compilation-unit index exceeds u32"))?;
                    Ok(merged.into_iter().map(|(low, high)| (low, high, cu)).collect())
                })
                .collect::<Result<Vec<_>>>()
        },
        || {
            let pubs: Vec<PubUnit<'_>> = if let Some(input) = input_pubs {
                input.names.iter().chain(&input.types).map(|unit| (unit.bytes, Some(unit.unit_offset))).collect()
            } else {
                let mut pubs = read_pubs(sections.pubnames, sections.endian)?;
                pubs.extend(read_pubs(sections.pubtypes, sections.endian)?);
                pubs
            };
            let mut symbols = bald_output_gdb_symbols::collect(
                &bald_output_gdb_pub_reuse::ReusingUnits {
                    encoded: bald_output_gdb_symbols::units::EncodedUnits { units: &pubs, endian: sections.endian },
                    reuse,
                },
                &unit_index,
                &type_index,
            )?;
            // Names and slots are now fixed; the CU vectors still shrink.
            let names: usize = symbols.par_iter().map(|(name, _)| name.len() + 1).sum();
            size_hint(names + table::table_size(symbols.len())? * 8);
            let plan = table::plan(&mut symbols)?;
            anyhow::Ok((symbols, plan))
        },
    );
    let address_batches = address_batches?;
    let (symbols, plan) = symbols?;

    const HEADER: usize = 6 * 4;
    let cu_offset = HEADER;
    let table_end = |start: usize, count: usize, stride: usize, what: &str| -> Result<usize> {
        count
            .checked_mul(stride)
            .and_then(|size| start.checked_add(size))
            .with_context(|| format!(".gdb_index {what} range overflows usize"))
    };
    let address_count = address_batches.iter().map(Vec::len).sum();
    let tu_offset = table_end(cu_offset, cus.len(), 16, "compilation-unit table")?;
    let addr_offset = table_end(tu_offset, tus.len(), 24, "type-unit table")?;
    let sym_offset = table_end(addr_offset, address_count, 20, "address table")?;
    let pool_offset = table_end(sym_offset, plan.table_size(), 8, "symbol table")?;
    let total_size = pool_offset.checked_add(plan.pool_size()).context(".gdb_index size overflows usize")?;
    size_hint(total_size);
    let offset_u32 = |offset, what| {
        u32::try_from(offset).map_err(|conversion_error| {
            int_context_message(conversion_error, format!(".gdb_index {what} offset exceeds u32"))
        })
    };

    let mut units = Vec::with_capacity(addr_offset);
    let mut put = |bytes: &[u8]| units.extend_from_slice(bytes);
    for value in [
        7u32,
        offset_u32(cu_offset, "compilation-unit table")?,
        offset_u32(tu_offset, "type-unit table")?,
        offset_u32(addr_offset, "address table")?,
        offset_u32(sym_offset, "symbol table")?,
        offset_u32(pool_offset, "constant pool")?,
    ] {
        put(&value.to_le_bytes());
    }
    for unit in &cus {
        put(&unit.offset.to_le_bytes());
        put(&unit.length.to_le_bytes());
    }
    for (unit, _) in &tus {
        put(&unit.offset.to_le_bytes());
        put(&unit.type_offset.to_le_bytes());
        put(&unit.type_signature.unwrap_or(0).to_le_bytes());
    }
    debug_assert_eq!(units.len(), addr_offset);
    Ok(Some(Index { units, address_batches, symbols, plan, sym_offset, pool_offset, size: total_size, main: None }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_dwarf_read::{DW_AT_LOW_PC, DW_FORM_ADDR};
    use bald_output_gdb_cu_vector::dedup_cu_vector;
    use bald_output_gdb_hash::symbol_hash;
    use bald_output_gdb_inputs::PubUnit;
    use bald_output_gdb_units::{read_ranges, unit_ranges};

    fn decode_pubs(section: &[u8]) -> Result<()> {
        let units = read_pubs(section, Endian::Little)?;
        let none = rustc_hash::FxHashMap::default();
        bald_output_gdb_symbols::collect(
            &bald_output_gdb_symbols::units::EncodedUnits { units: &units, endian: Endian::Little },
            &none,
            &none,
        )
        .map(drop)
    }

    #[test]
    fn version9_main_shortcut_preserves_tables_and_initializes_all_bytes() {
        let info = [8, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 0];
        let sections = DebugSections { info: &info, ..DebugSections::default() };
        let base = prepare(&sections, None, &|_| {}).unwrap().unwrap().into_vec();
        let index = prepare(&sections, None, &|_| {}).unwrap().unwrap().with_main(0x1c, b"app::entry").unwrap();
        let mut encoded = vec![0xff; index.len()];
        index.write(&mut encoded);
        let word = |bytes: &[u8], at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(word(&encoded, 0), 9);
        for at in [4, 8, 12, 16] {
            assert_eq!(word(&encoded, at), word(&base, at) + 4);
        }
        let shortcut = word(&encoded, 20);
        let pool = word(&encoded, 24);
        let old_pool = word(&base, 20);
        assert_eq!(shortcut, old_pool + 4);
        assert_eq!(pool, shortcut + 8);
        assert_eq!(&encoded[28..shortcut], &base[24..old_pool]);
        assert_eq!(word(&encoded, shortcut), 0x1c);
        let name = word(&encoded, shortcut + 4);
        assert_eq!(&encoded[pool..pool + name], &base[old_pool..]);
        assert_eq!(&encoded[pool + name..], b"app::entry\0");
    }

    #[test]
    fn pubnames_rejects_short_declared_unit() {
        let mut section = vec![0; 18];
        section[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(decode_pubs(&section).is_err());
    }

    #[test]
    fn cu_vectors_keep_first_occurrences_and_distinct_flags() {
        let mut seen = rustc_hash::FxHashSet::default();
        // Cross the small-vector boundary and reuse the scratch set between
        // vectors with overlapping entries, as build does for shared types.
        for count in [0, 1, 16, 17, 128, 16, 128] {
            let mut vector: Vec<u32> = (0..count).map(|i| ((i % 3) << 24) | ((count - i) % 7)).collect();
            let mut expected = Vec::new();
            for &value in &vector {
                if !expected.contains(&value) {
                    expected.push(value);
                }
            }
            dedup_cu_vector(&mut vector, &mut seen);
            assert_eq!(vector, expected);
        }
    }

    #[test]
    fn shared_symbol_index_preserves_cu_order_across_pub_sections() {
        let mut info = Vec::new();
        for _ in 0..40 {
            info.extend_from_slice(&8u32.to_le_bytes());
            info.extend_from_slice(&4u16.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes());
            info.extend_from_slice(&[8, 0]); // Address size and empty root DIE.
        }
        let pub_unit = |cu: u32, flags: u8| {
            let mut body = Vec::new();
            body.extend_from_slice(&2u16.to_le_bytes());
            body.extend_from_slice(&(cu * 12).to_le_bytes());
            body.extend_from_slice(&12u32.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.push(flags);
            body.extend_from_slice(b"shared\0");
            body.extend_from_slice(&0u32.to_le_bytes());
            let mut unit = (body.len() as u32).to_le_bytes().to_vec();
            unit.extend(body);
            unit
        };
        let mut pubnames = Vec::new();
        let mut expected = Vec::new();
        for cu in (0..40).rev() {
            pubnames.extend(pub_unit(cu, 0x10));
            pubnames.extend(pub_unit(cu, 0x10));
            expected.push(0x1000_0000 | cu);
        }
        let mut pubtypes = pub_unit(39, 0x10); // Duplicate across sections.
        pubtypes.extend(pub_unit(39, 0x90)); // Same CU, different flags.
        pubtypes.extend(pub_unit(40, 0x10)); // Stale unit, omitted.
        expected.push(0x9000_0000 | 39);
        let sections =
            DebugSections { info: &info, pubnames: &pubnames, pubtypes: &pubtypes, ..DebugSections::default() };
        let index = build(&sections, None).unwrap().unwrap();
        // Input units carry their relocated offset beside unrelocated bytes.
        let unrelocated = |section: &[u8]| {
            let mut units = Vec::new();
            let mut at = 0;
            while at < section.len() {
                let len = u32::from_le_bytes(section[at..at + 4].try_into().unwrap()) as usize;
                let offset = u32::from_le_bytes(section[at + 6..at + 10].try_into().unwrap());
                let mut bytes = section[at..at + 4 + len].to_vec();
                bytes[6..10].fill(0);
                units.push((bytes, u64::from(offset)));
                at += 4 + len;
            }
            units
        };
        let (names, types) = (unrelocated(&pubnames), unrelocated(&pubtypes));
        fn units(units: &[(Vec<u8>, u64)]) -> Vec<PubUnit<'_>> {
            units.iter().map(|(bytes, unit_offset)| PubUnit { bytes, unit_offset: *unit_offset }).collect()
        }
        let input = InputPubs { names: units(&names), types: units(&types) };
        let without_sections = DebugSections { info: &info, ..DebugSections::default() };
        assert_eq!(build(&without_sections, Some(&input)).unwrap().unwrap(), index);
        // A reused output's pages hold old bytes: every byte must be written.
        let planned = prepare(&sections, None, &|_| {}).unwrap().unwrap();
        let mut stale = vec![0xff; planned.len()];
        planned.write(&mut stale);
        assert_eq!(stale, index);
        let word = |at| u32::from_le_bytes(index[at..at + 4].try_into().unwrap()) as usize;
        let pool = word(20);
        let slot = word(16) + (symbol_hash(b"shared") as usize & 1023) * 8;
        let name = pool + word(slot);
        assert_eq!(&index[name..name + 7], b"shared\0");
        let vector = pool + word(slot + 4);
        assert_eq!(word(vector), expected.len());
        let values: Vec<_> = (0..expected.len()).map(|i| word(vector + 4 + i * 4) as u32).collect();
        assert_eq!(values, expected);
    }

    /// The four hashes gdb computes for the symbols in a three-file program,
    /// checked against the slots lld's index puts them in.
    #[test]
    fn symbol_hash_matches_gdb() {
        for (name, slot) in [(&b"bar"[..], 202), (&b"baz"[..], 210), (&b"main"[..], 489), (&b"int"[..], 754)] {
            assert_eq!(symbol_hash(name) & 1023, slot, "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn leb128_round_trips_the_awkward_values() {
        let bytes = [0xe5u8, 0x8e, 0x26, 0x7f, 0x80, 0x01];
        let mut r = Reader::new(&bytes);
        assert_eq!(r.uleb().unwrap(), 624485);
        assert_eq!(r.sleb().unwrap(), -1);
        assert_eq!(r.uleb().unwrap(), 128);
    }

    #[test]
    fn rejects_leb128_values_wider_than_the_destination() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        let error = Reader::new(&unsigned).uleb().unwrap_err();
        assert!(error.to_string().contains("exceeds u64"), "{error}");

        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        let error = Reader::new(&signed).sleb().unwrap_err();
        assert!(error.to_string().contains("exceeds i64"), "{error}");
    }

    #[test]
    fn rejects_unit_ranges_outside_the_section() {
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&20u32.to_le_bytes());
        truncated.extend_from_slice(&[0; 8]);
        assert!(units(&truncated, false, Endian::Little).err().unwrap().to_string().contains("extends past"));

        // A declared length that is smaller than the DWARF 4 unit header must
        // not let header reads bleed into the following unit.
        let mut short_header = Vec::new();
        short_header.extend_from_slice(&2u32.to_le_bytes());
        short_header.extend_from_slice(&4u16.to_le_bytes());
        short_header.extend_from_slice(&0u32.to_le_bytes());
        short_header.push(8);
        assert!(units(&short_header, false, Endian::Little).err().unwrap().to_string().contains("section ends"));
    }

    #[test]
    fn rejects_overflowing_range_addresses() {
        let mut ranges = Vec::new();
        ranges.extend_from_slice(&1u64.to_le_bytes());
        ranges.extend_from_slice(&8u64.to_le_bytes());
        assert!(read_ranges(&ranges, 0, u64::MAX - 4, 8, Endian::Little).is_err());
    }

    #[test]
    fn root_die_cannot_read_past_its_declared_unit() {
        let abbrev = [1, 0x11, 0, DW_AT_LOW_PC as u8, DW_FORM_ADDR as u8, 0, 0, 0];
        let mut info = Vec::new();
        info.extend_from_slice(&8u32.to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        info.push(8);
        info.push(1);
        let units = units(&info, false, Endian::Little).unwrap();
        info.extend_from_slice(&0x1234u64.to_le_bytes());
        let sections = DebugSections { info: &info, abbrev: &abbrev, ..DebugSections::default() };

        let error = unit_ranges(&sections, &units[0]).unwrap_err();
        assert!(error.to_string().contains("section ends"), "{error}");
    }

    #[test]
    fn pubnames_strings_cannot_read_past_their_declared_unit() {
        let mut pubs = Vec::new();
        pubs.extend_from_slice(&16u32.to_le_bytes());
        pubs.extend_from_slice(&2u16.to_le_bytes());
        pubs.extend_from_slice(&0u32.to_le_bytes());
        pubs.extend_from_slice(&8u32.to_le_bytes());
        pubs.extend_from_slice(&1u32.to_le_bytes());
        pubs.push(0);
        pubs.push(b'x');
        pubs.push(0);

        let error = decode_pubs(&pubs).expect_err("pubnames must be rejected");
        assert!(error.to_string().contains("section ends"), "{error}");
    }
}
