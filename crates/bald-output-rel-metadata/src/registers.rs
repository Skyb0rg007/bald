//! Register numbers are metadata, not unresolved symbol addresses.
use crate::SymbolSection;
use anyhow::Result;
use bald_elf_abi::Sym;
use bald_error::implementation::integer_context as integer;
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

pub fn preserve(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    syms: &mut Vec<Sym>,
    sections: &mut Vec<SymbolSection>,
    strings: &mut Vec<u8>,
    globals: &mut [u32],
) -> Result<()> {
    if !files
        .iter()
        .find(|f| f.e_machine != 0)
        .is_some_and(|f| f.e_machine == bald_elf_types::EM_SPARCV9)
    {
        return Ok(());
    }
    let mut seen = [false; 8];
    let mut used = [0; 8];
    for (file, object) in files.iter().enumerate() {
        for (input, symbol) in object.symbols.iter().enumerate() {
            if symbol.sym_type() != 13 {
                continue;
            }
            let register = usize::try_from(symbol.st_value)
                .map_err(|e| integer(e, "invalid SPARC register"))?;
            anyhow::ensure!(
                matches!(register, 2 | 3 | 6 | 7),
                "invalid SPARC register {register}"
            );
            if seen[register] {
                continue;
            }
            seen[register] = true;
            let global = input
                .checked_sub(object.first_global)
                .and_then(|i| resolution.file_globals[file].get(i));
            let existing = global.map_or(0, |g| globals[g.index()]);
            let index = if existing != 0 && !used.contains(&existing) {
                existing as usize
            } else {
                let index = syms.len();
                syms.push(*symbol);
                sections.push(SymbolSection::Reserved(bald_elf_types::SHN_UNDEF));
                if existing == 0
                    && let Some(global) = global
                {
                    globals[global.index()] = u32::try_from(index)
                        .map_err(|e| integer(e, "SPARC symbol index exceeds u32"))?;
                }
                index
            };
            used[register] =
                u32::try_from(index).map_err(|e| integer(e, "SPARC symbol index exceeds u32"))?;
            let name = object.sym_name(symbol);
            let offset = u32::try_from(strings.len())
                .map_err(|e| integer(e, "SPARC string table exceeds u32"))?;
            strings.extend_from_slice(name);
            strings.push(0);
            syms[index] = Sym {
                st_name: offset,
                ..*symbol
            };
        }
    }
    Ok(())
}
