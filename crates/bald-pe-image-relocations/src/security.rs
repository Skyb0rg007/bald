//! Control-flow guard tables: reserve space before layout, resolve RVAs afterwards.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, SymbolId};
use bald_pe_comdat::{Comdat, comdat_info};
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_write_plan::{Def, NO_RVA, PeOptions};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use rayon::prelude::*;

#[derive(Clone)]
enum Target {
    Input(usize, SymbolId, bool),
    Named(Vec<u8>),
    Delay(u64),
}
struct Table {
    entries: Vec<Target>,
    out: Option<OutputSectionId>,
    offset: u64,
    values: Vec<u32>,
}
pub struct Security {
    tables: [Table; 5],
    flags: u64,
    /// x86: set IMAGE_DLLCHARACTERISTICS_NO_SEH (see `no_seh`).
    safe_seh: bool,
}
// The names i386 C code reaches them by; other machines drop the leading
// underscore (see `mangle`).
const TABLE_NAMES: [&[u8]; 5] = [
    b"___guard_fids_table",
    b"___guard_iat_table",
    b"___guard_longjmp_table",
    b"___guard_eh_cont_table",
    // x86 SafeSEH: the exception handlers `.sxdata` names, as lld-link
    // gives the load configuration them.
    b"___safe_se_handler_table",
];
const COUNT_NAMES: [&[u8]; 5] = [
    b"___guard_fids_count",
    b"___guard_iat_count",
    b"___guard_longjmp_count",
    b"___guard_eh_cont_count",
    b"___safe_se_handler_count",
];
/// lld-link's `mangle()`: the C name `name` has on i386, with its leading
/// underscore, or the undecorated name elsewhere.
fn mangle(name: &'static [u8], i386: bool) -> &'static [u8] {
    if i386 { name } else { &name[1..] }
}
const SAFE_SEH: usize = 4;

pub fn reserve(
    objects: &[CoffObject<'_>],
    prepared: &mut Prepared<'_>,
    opts: &PeOptions,
) -> Result<Security> {
    let mut tables: [Table; 5] = std::array::from_fn(|_| Table {
        entries: Vec::new(),
        out: None,
        offset: 0,
        values: Vec::new(),
    });
    let scanned: Vec<Result<_>> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| {
            let mut entries: [Vec<Target>; 5] = std::array::from_fn(|_| Vec::new());
            let features = object
                .symbols
                .iter()
                .filter(|s| object.symbol_name(s) == b"@feat.00")
                .fold(0, |features, s| features | s.value);
            let (cf, ehcont) = (features & 0x800 != 0, features & 0x4000 != 0);
            if opts.safe_seh {
                ensure!(
                    features & 1 != 0,
                    "/safeseh: {} is not compatible with SEH",
                    object.name
                );
                for (si, section) in object.sections.iter().enumerate() {
                    if object.section_name_at(si) == b".sxdata" {
                        for bytes in object.section_data(section).as_chunks::<4>().0 {
                            let index = u32::from_le_bytes(*bytes);
                            ensure!(
                                (index as usize) < object.symbols.len(),
                                "{}: .sxdata names symbol {index} past the table",
                                object.name
                            );
                            entries[SAFE_SEH].push(Target::Input(
                                oi,
                                SymbolId::from_u32(index),
                                true,
                            ));
                        }
                    }
                }
            }
            if !opts.guard_cf {
                return Ok((cf, entries));
            }
            let roles = comdat_info(object)?;
            for (si, section) in object.sections.iter().enumerate() {
                let kind = match object.section_name_at(si) {
                    b".gfids$y" if cf => Some(0),
                    b".giats$y" if cf => Some(1),
                    b".gljmp$y" if cf && opts.guard_longjmp => Some(2),
                    b".gehcont$y" if ehcont && opts.guard_ehcont => Some(3),
                    _ => None,
                };
                if let Some(kind) = kind {
                    let mut owner = si;
                    for depth in 0..=roles.len() {
                        ensure!(depth < roles.len(), "cyclic CFG COMDAT association");
                        match roles[owner] {
                            Some(Comdat::Associative { parent }) => owner = parent.index(),
                            _ => break,
                        }
                    }
                    if owner != si && prepared.placements[oi][owner].dropped {
                        continue;
                    }
                    let data = object.section_data(section);
                    ensure!(
                        data.len().is_multiple_of(4),
                        "{}: malformed CFG symbol-index section",
                        object.name
                    );
                    for bytes in data.as_chunks::<4>().0 {
                        let index = u32::from_le_bytes(*bytes);
                        let symbol = object
                            .symbols
                            .get(index as usize)
                            .context("CFG symbol index is out of range")?;
                        ensure!(
                            symbol.storage_class != 0,
                            "CFG metadata references an auxiliary symbol"
                        );
                        entries[kind].push(Target::Input(oi, SymbolId::from_u32(index), true));
                        if kind == 1 {
                            let name = object
                                .symbol_name(symbol)
                                .strip_prefix(b"__imp_")
                                .unwrap_or(object.symbol_name(symbol));
                            if let Ok(name) = std::str::from_utf8(name)
                                && let Some(&offset) = prepared.delay_plan.load_thunks.get(name)
                            {
                                entries[0].push(Target::Delay(offset));
                            }
                        }
                    }
                } else if !cf && !prepared.placements[oi][si].dropped {
                    for reloc in object.relocs(si) {
                        entries[0].push(Target::Input(oi, reloc.symbol, false));
                    }
                }
            }
            Ok((cf, entries))
        })
        .collect();
    let mut instrumented = false;
    for scanned in scanned {
        let (cf, entries) = scanned?;
        instrumented |= cf;
        for (table, entries) in tables.iter_mut().zip(entries) {
            table.entries.extend(entries);
        }
    }
    if opts.safe_seh && !tables[SAFE_SEH].entries.is_empty() {
        let size = u64::try_from(tables[SAFE_SEH].entries.len())?
            .checked_mul(4)
            .context("SafeSEH table size overflows u64")?;
        let (index, offset) = bald_pe_image_layout::layout::reserve_rdata(prepared, size)?;
        tables[SAFE_SEH].out = Some(index);
        tables[SAFE_SEH].offset = offset;
    }
    if opts.guard_cf {
        tables[0]
            .entries
            .push(Target::Named(opts.entry.as_bytes().to_vec()));
        for export in &prepared.export_requests {
            if !export.forwarder {
                tables[0]
                    .entries
                    .push(Target::Named(export.target.as_bytes().to_vec()));
            }
        }
        for table in &mut tables[..SAFE_SEH] {
            if table.entries.is_empty() {
                continue;
            }
            let size = u64::try_from(table.entries.len())?
                .checked_mul(4)
                .context("CFG table size overflows u64")?;
            let (index, offset) = bald_pe_image_layout::layout::reserve_rdata(prepared, size)?;
            table.out = Some(index);
            table.offset = offset;
        }
    }
    Ok(Security {
        safe_seh: opts.safe_seh,
        tables,
        flags: if opts.guard_cf {
            0x500
                | if opts.guard_longjmp { 0x10000 } else { 0 }
                | if opts.guard_ehcont { 0x400000 } else { 0 }
        } else if instrumented {
            0x100
        } else {
            0
        },
    })
}

impl Security {
    pub fn resolve(
        &mut self,
        objects: &[CoffObject<'_>],
        prepared: &Prepared<'_>,
        symbols: &mut Symbols<'_>,
        imports: &ImportAddresses,
    ) -> Result<()> {
        for (kind, table) in self.tables.iter_mut().enumerate() {
            for entry in &table.entries {
                let resolved = match entry {
                    Target::Input(oi, id, explicit) => {
                        let symbol = &objects[*oi].symbols[id.index()];
                        let name = objects[*oi].symbol_name(symbol);
                        if symbols.local_rvas[*oi][id.index()] != NO_RVA {
                            let placement =
                                prepared.placements[*oi][symbol.section_number as usize - 1];
                            let executable = prepared.outsecs[placement.out.index()].chars
                                & IMAGE_SCN_MEM_EXECUTE
                                != 0;
                            (*explicit
                                || kind != 0
                                || (executable && symbol.sym_type & 0x30 == 0x20))
                                .then_some(symbols.local_rvas[*oi][id.index()])
                        } else {
                            named(name, kind, prepared, symbols, imports)
                        }
                    }
                    Target::Named(name) => named(name, kind, prepared, symbols, imports),
                    Target::Delay(offset) => prepared.delay_layout.map(|layout| {
                        prepared.outsecs[layout.text.index()].rva + layout.text_off + offset
                    }),
                };
                if let Some(rva) = resolved {
                    table.values.push(u32::try_from(rva)?);
                }
            }
            table.values.sort_unstable();
            table.values.dedup();
            symbols.absolutes.insert(
                mangle(COUNT_NAMES[kind], prepared.i386),
                table.values.len() as u64,
            );
            if table.values.is_empty() {
                symbols
                    .absolutes
                    .insert(mangle(TABLE_NAMES[kind], prepared.i386), 0);
            } else {
                let out = table.out.context("CFG table has no output section")?;
                symbols.replace_definition(
                    mangle(TABLE_NAMES[kind], prepared.i386),
                    Def::synthetic(prepared.outsecs[out.index()].rva + table.offset, out),
                );
            }
        }
        // Without a SafeSEH table an i386 load configuration's references
        // read as no table, as lld-link defines them; other machines have
        // no such symbols.
        if !self.safe_seh {
            if prepared.i386 {
                symbols.absolutes.insert(TABLE_NAMES[SAFE_SEH], 0);
                symbols.absolutes.insert(COUNT_NAMES[SAFE_SEH], 0);
            } else {
                symbols
                    .absolutes
                    .remove(mangle(TABLE_NAMES[SAFE_SEH], false));
                symbols
                    .absolutes
                    .remove(mangle(COUNT_NAMES[SAFE_SEH], false));
            }
        }
        symbols
            .absolutes
            .entry(mangle(b"___enclave_config", prepared.i386))
            .or_insert(0);
        symbols
            .absolutes
            .insert(mangle(b"___guard_flags", prepared.i386), self.flags);
        Ok(())
    }
    pub fn write(&self, file: &mut [u8], prepared: &Prepared<'_>) -> Result<()> {
        for table in &self.tables {
            let Some(out) = table.out else {
                continue;
            };
            let offset = usize::try_from(prepared.outsecs[out.index()].file_off + table.offset)?;
            let bytes = file
                .get_mut(offset..offset + table.values.len() * 4)
                .context("CFG table extends past image")?;
            for (dst, rva) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(&table.values) {
                *dst = rva.to_le_bytes();
            }
        }
        Ok(())
    }
}
fn named(
    name: &[u8],
    kind: usize,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
) -> Option<u64> {
    if let Some(def) = symbols.definitions.get(name) {
        return (kind != 0 || prepared.outsecs[def.out.index()].chars & IMAGE_SCN_MEM_EXECUTE != 0)
            .then_some(def.rva);
    }
    let name = std::str::from_utf8(name).ok()?;
    if kind == 1 {
        imports.slots.get(name.strip_prefix("__imp_")?).copied()
    } else {
        imports.thunks.get(name).copied()
    }
}

impl Security {
    /// lld-link's IMAGE_DLLCHARACTERISTICS_NO_SEH under `/safeseh`: no
    /// handler, or no load configuration to point the loader at them.
    pub fn no_seh(&self, symbols: &Symbols<'_>) -> bool {
        self.safe_seh
            && (self.tables[SAFE_SEH].values.is_empty()
                || !symbols
                    .definitions
                    .contains_key(b"__load_config_used".as_slice()))
    }
}

pub fn load_config(
    file: &[u8],
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
) -> Result<[u64; 2]> {
    // i386's C name for it has one more underscore.
    let Some(def) = [b"_load_config_used".as_slice(), b"__load_config_used"]
        .iter()
        .find_map(|name| symbols.definitions.get(name))
    else {
        return Ok([0, 0]);
    };
    let section = &prepared.outsecs[def.out.index()];
    let offset = usize::try_from(section.file_off + def.rva - section.rva)?;
    let size = u32::from_le_bytes(
        file.get(offset..offset + 4)
            .context("truncated load configuration")?
            .try_into()
            .unwrap(),
    );
    ensure!(
        u64::from(size) <= section.size - (def.rva - section.rva),
        "load configuration extends past its section"
    );
    // As lld-link: the structure must also fit the input section holding it,
    // or the loader would read whatever the layout put after it.
    if let Some((object, symbol)) = def.source()
        && let Some(object) = objects.get(object)
        && let Some(symbol) = object.symbols.get(symbol)
        && let Some(chunk) = usize::try_from(symbol.section_number - 1)
            .ok()
            .and_then(|index| object.sections.get(index))
    {
        ensure!(
            u64::from(size)
                <= u64::from(chunk.size_of_raw_data).saturating_sub(symbol.value.into()),
            "_load_config_used specifies a size larger than its containing section chunk"
        );
    }
    Ok([def.rva, u64::from(size)])
}
