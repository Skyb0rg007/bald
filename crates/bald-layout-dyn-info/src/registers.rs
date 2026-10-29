//! SPARC register reservations have no definition address, but do have a register number.
use anyhow::{Context, Result, bail};
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_elf_abi::Sym;
use bald_error::implementation::integer_context as int_context;
use bald_input_types::{DsoId, DynamicSymbolId, FileRef};
use bald_layout_types::DynamicSymbolHash;
use bald_resolve_types::Resolution;

pub(super) fn build(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    symbols: &mut super::dynsym::BuiltSymbols,
    aliases: usize,
    dsos: &[SharedObject<'_>],
    retained: &[DsoId],
) -> Result<Vec<(DynamicSymbolId, Sym)>> {
    let mut reservations: [Option<&[u8]>; 8] = [None; 8];
    let mut records = Vec::new();
    let mut next = 1 + symbols.dynsyms.len() + aliases;
    for object in files {
        for symbol in object.symbols {
            if symbol.sym_type() != 13 {
                continue;
            }
            let register = usize::try_from(symbol.st_value).unwrap_or(usize::MAX);
            if !matches!(register, 2 | 3 | 6 | 7) {
                let value = symbol.st_value;
                bail!("{}: invalid SPARC register symbol {value}", object.name);
            }
            let name = object.sym_name(symbol);
            if let Some(previous) = reservations[register] {
                if previous != name {
                    bail!(
                        "{}: conflicting SPARC register reservations for %g{register}",
                        object.name
                    );
                }
                continue;
            }
            reservations[register] = Some(name);
            if !name.is_empty() {
                for &id in retained {
                    let library = dsos
                        .get(id.index())
                        .context("SPARC retained DSO index is out of range")?;
                    if library.defs.contains_key(name)
                        || library.refs.iter().any(|reference| {
                            reference.kind != DsoRefKind::Needed && reference.name == name
                        })
                    {
                        bail!(
                            "{}: symbol {} has both SPARC register and ordinary types",
                            library.name,
                            String::from_utf8_lossy(name)
                        );
                    }
                }
            }
            let existing = resolution
                .lookup_idx(name)
                .and_then(|g| symbols.map.get(g))
                .filter(|index| !records.iter().any(|(used, _)| used == index));
            let (index, offset) = if let Some(index) = existing {
                let global = symbols
                    .dynsyms
                    .iter()
                    .position(|g| symbols.map.get(*g) == Some(index))
                    .context("SPARC register has no dynamic global")?;
                (index, symbols.name_offsets[global].get())
            } else {
                let index = DynamicSymbolId::from_u32(u32::try_from(next).map_err(|error| {
                    int_context(error, "SPARC dynamic-symbol count exceeds u32")
                })?);
                next += 1;
                let offset = u32::try_from(symbols.dynstr.len()).map_err(|error| {
                    int_context(error, "SPARC dynamic string table exceeds 4 GiB")
                })?;
                symbols.dynstr.extend_from_slice(name);
                symbols.dynstr.push(0);
                if !symbols.hashes.is_empty() {
                    let hashes = bald_layout_dyn_common::dynamic_symbol_hashes(
                        name,
                        bald_args_elf::HashStyle::Both,
                    );
                    symbols.hashes.push(DynamicSymbolHash::from(hashes));
                }
                (index, offset)
            };
            records.push((
                index,
                Sym {
                    st_name: offset,
                    st_info: (1 << 4) | 13,
                    st_other: 0,
                    st_shndx: 0,
                    st_value: register as u64,
                    st_size: 0,
                },
            ));
        }
    }
    records.sort_unstable_by_key(|(index, _)| index.get());
    Ok(records)
}
