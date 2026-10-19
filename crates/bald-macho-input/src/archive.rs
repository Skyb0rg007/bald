//! Symbol-only archive analysis. Selected members still use the full parser.

use anyhow::{Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use bald_macho_read::{array_bounds, is_macho, load_commands, read_at, validate_string_table};
use bald_macho_types::{
    LC_LINKER_OPTION, LC_SYMTAB, LoadCommand, MH_OBJECT, MachHeader64, Nlist64, SymtabCommand,
};

pub struct ArchiveSymbols<'data> {
    pub defined: Vec<&'data [u8]>,
    pub undefined: Vec<&'data [u8]>,
}

/// Borrow external names without allocating sections, relocations or local
/// symbols. Autolink commands need the ordinary parser before extraction;
/// unusual symbol-table layouts use it too, keeping their existing semantics.
pub fn scan_archive_symbols<'data>(
    name: &str,
    data: &'data [u8],
) -> bald_error::Result<Option<ArchiveSymbols<'data>>> {
    scan(name, data).with_kind(ErrorKind::MalformedInput)
}

fn scan<'data>(name: &str, data: &'data [u8]) -> Result<Option<ArchiveSymbols<'data>>> {
    if !is_macho(data) || data.len() < 32 {
        bail!("{name}: not a 64-bit Mach-O object");
    }
    let header: MachHeader64 = read_at(data, 0, "Mach-O header")?;
    if header.filetype != MH_OBJECT {
        bail!(
            "{name}: not a Mach-O relocatable object (filetype {})",
            header.filetype
        );
    }
    let commands = load_commands(data, &header)?;
    let mut symtab = None;
    let mut off = 32;
    for _ in 0..header.ncmds {
        let command: LoadCommand = read_at(commands, off, "load command")?;
        let size = command.cmdsize as usize;
        if size < 8 {
            bail!("{name}: bad load command size");
        }
        let end = array_bounds(commands, off, size, 1, "load command")?;
        match command.cmd {
            LC_LINKER_OPTION => return Ok(None),
            LC_SYMTAB => {
                if symtab.is_some() || size < std::mem::size_of::<SymtabCommand>() {
                    return Ok(None);
                }
                symtab = Some(read_at::<SymtabCommand>(data, off, "LC_SYMTAB")?);
            }
            _ => {}
        }
        off = end;
    }
    let Some(table) = symtab else {
        return Ok(None);
    };
    let symbols_end = array_bounds(
        data,
        table.symoff as usize,
        table.nsyms as usize,
        16,
        "symbol table",
    )?;
    let strings_end = array_bounds(
        data,
        table.stroff as usize,
        table.strsize as usize,
        1,
        "string table",
    )?;
    let strings = &data[table.stroff as usize..strings_end];
    validate_string_table(name, strings, "string table")?;
    let mut result = ArchiveSymbols {
        defined: Vec::new(),
        undefined: Vec::new(),
    };
    for record in data[table.symoff as usize..symbols_end].as_chunks::<16>().0 {
        let symbol: Nlist64 = bytemuck::pod_read_unaligned(record);
        let offset = symbol.n_strx as usize;
        if offset >= strings.len() {
            bail!("{name}: symbol name offset {offset} is outside its string table");
        }
        if symbol.is_stab() || !symbol.is_ext() {
            continue;
        }
        let defined = symbol.is_defined_sect()
            || symbol.is_common()
            || symbol.is_absolute()
            || symbol.n_type_field() == bald_macho_types::N_INDR;
        if !defined && !symbol.is_undef() {
            continue;
        }
        let symbol_name = if offset == 0 {
            &strings[..0]
        } else {
            let rest = &strings[offset..];
            &rest[..memchr::memchr(0, rest).unwrap()]
        };
        if defined {
            result.defined.push(symbol_name);
            if symbol.n_type_field() == bald_macho_types::N_INDR {
                let target = usize::try_from(symbol.n_value)
                    .ok()
                    .filter(|&offset| offset != 0 && offset < strings.len())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "{name}: indirect symbol target is outside its string table"
                        )
                    })?;
                let rest = &strings[target..];
                result
                    .undefined
                    .push(&rest[..memchr::memchr(0, rest).unwrap()]);
            }
        } else {
            result.undefined.push(symbol_name);
        }
    }
    Ok(Some(result))
}
