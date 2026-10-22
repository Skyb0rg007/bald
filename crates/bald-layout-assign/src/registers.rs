//! SPARC register reservations are ABI records, including nameless scratch ones.
use anyhow::{Result, bail};
use bald_elf_abi::Sym;
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolId};
use bald_layout_assign_symbols::{CachedSymbolOrigin, NamedSymbol};

pub(super) fn append<'link>(
    files: &[FileRef<'link>],
    records: &mut Vec<NamedSymbol<'link>>,
    origins: &mut Vec<CachedSymbolOrigin>,
    record_origins: bool,
) -> Result<()> {
    let mut registers: [Option<&[u8]>; 8] = [None; 8];
    for (file, object) in files.iter().enumerate() {
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.sym_type() != 13 {
                continue;
            } // STT_SPARC_REGISTER
            let register_value = symbol.st_value;
            let register = usize::try_from(register_value).unwrap_or(usize::MAX);
            if !matches!(register, 2 | 3 | 6 | 7) {
                bail!(
                    "{}: invalid SPARC register symbol {}",
                    object.name,
                    register_value
                );
            }
            let name = object.sym_name(symbol);
            if let Some(previous) = registers[register] {
                if previous != name {
                    bail!(
                        "{}: conflicting SPARC register reservations for %g{register}",
                        object.name
                    );
                }
                continue;
            }
            registers[register] = Some(name);
            records.push((
                Sym {
                    st_name: 0,
                    ..*symbol
                },
                name,
            ));
            if record_origins {
                origins.push(Some(InputSymbolId::new(
                    FileId::from_usize_unchecked(file),
                    SymbolId::from_usize_unchecked(index),
                )));
            }
        }
    }
    Ok(())
}
