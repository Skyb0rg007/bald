//! Native CTF metadata linking. Ordinary links allocate no CTF state.
mod limits;
pub mod relink;
use anyhow::{Context, Result, ensure};
use bald_ctf_link::Input;
use bald_ctf_read::read_with_usage;
use bald_ctf_types::{Limits, ReadContext, Symbol, SymbolKind};
use bald_input_types::FileRef;

pub struct Merged {
    pub bytes: Vec<u8>,
    pub sections: Vec<(usize, usize)>,
    pub labels: Option<Vec<u8>>,
}

pub fn merged(files: &[FileRef<'_>], capture_labels: bool) -> Result<Option<Merged>> {
    if !files.iter().any(|file| file.name_flags.ctf()) {
        return Ok(None);
    }
    let limits = ctf_limits()?;
    let mut sections = Vec::new();
    for (fi, file) in files.iter().enumerate().filter(|(_, file)| file.name_flags.ctf()) {
        for (si, header) in file.sections.iter().enumerate() {
            if file.section_name(header) == b".ctf" && header.sh_flags & bald_elf_types::SHF_EXCLUDE == 0 {
                // Partial links can leave empty .ctf sections alongside the
                // merged dictionary; these carry no metadata to decode.
                if file.section_bytes(si)?.is_empty() {
                    continue;
                }
                ensure!(sections.len() < limits.max_dictionaries, "CTF section count limit exceeded");
                sections.push((fi, si));
            }
        }
    }
    if sections.is_empty() {
        return Ok(None);
    }
    let mut remaining = limits;
    let mut metadata_names_left = limits.max_strings;
    let mut inputs = Vec::with_capacity(sections.len());
    let mut provenance = capture_labels.then(|| Vec::with_capacity(sections.len()));
    for &(fi, si) in &sections {
        let file = files[fi];
        let names_before = metadata_names_left;
        ensure!(file.symbols.len() <= limits.max_references, "{}: too many ELF symbols for CTF", file.name);
        ensure!(file.strtab.len() <= limits.max_strings, "CTF ELF string table limit exceeded");
        let symbols: Vec<_> = file
            .symbols
            .iter()
            .map(|symbol| {
                let name = file.sym_name(symbol);
                charge_name(&mut metadata_names_left, name)?;
                Ok(Symbol {
                    name,
                    kind: symbol_kind(symbol.sym_type()),
                    defined: !symbol.is_undef(),
                    value: symbol.st_value,
                })
            })
            .collect::<Result<_>>()?;
        let dynamic = dynamic_metadata(file, limits, &mut metadata_names_left)?;
        let context = ReadContext {
            strings: Some(file.strtab),
            symbols: &symbols,
            dynamic_strings: dynamic.strings,
            dynamic_symbols: &dynamic.symbols,
        };
        if file.elf32
            || file.big_endian
            || dynamic.strings.is_some()
            || file.sections[si].sh_flags & bald_elf_types::SHF_COMPRESSED != 0
        {
            provenance = None;
        }
        let (mut container, used) = read_with_usage(file.section_bytes(si)?, context, remaining)
            .with_context(|| format!("{}: cannot decode CTF", file.name))?;
        // GNU libctf labels i386 partial-link archives LP64 too. Their types
        // still use the containing ELF's model, as raw dictionaries do.
        let model = if file.elf32 { 1 } else { 2 };
        ensure!(
            container.model == 0 || container.model == model || file.elf32 && container.model == 2,
            "{}: CTF data model disagrees with ELF class",
            file.name
        );
        container.model = model;
        remaining.max_bytes =
            remaining.max_bytes.checked_sub(used.expanded_bytes).context("CTF aggregate byte limit exceeded")?;
        remaining.max_strings =
            remaining.max_strings.checked_sub(used.copied_strings).context("CTF aggregate string limit exceeded")?;
        remaining.max_types =
            remaining.max_types.checked_sub(used.types).context("CTF aggregate type limit exceeded")?;
        remaining.max_references =
            remaining.max_references.checked_sub(used.references).context("CTF aggregate reference limit exceeded")?;
        remaining.max_dictionaries = remaining
            .max_dictionaries
            .checked_sub(used.dictionaries)
            .context("CTF aggregate dictionary limit exceeded")?;
        if let Some(provenance) = &mut provenance {
            provenance.push((fi, si, used, names_before - metadata_names_left));
        }
        inputs.push(Input { name: file.name.as_bytes().to_vec(), container });
    }
    let prepared = if let Some(provenance) = provenance {
        let sources = provenance
            .iter()
            .zip(&inputs)
            .map(|(&(fi, si, read_usage, metadata_name_bytes), input)| {
                let file = files[fi];
                Ok(bald_ctf_relabel::Source {
                    key: file.name,
                    ctf: file.section_bytes(si)?,
                    elf_strings: file.strtab,
                    container: &input.container,
                    read_usage,
                    metadata_name_bytes,
                    symbol_count: file.symbols.len(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        bald_ctf_relabel::prepare(&sources, limits).ok().flatten()
    } else {
        None
    };
    let (merged, input_usage) =
        bald_ctf_link::merge_with_usage(inputs, limits).context("cannot merge CTF dictionaries")?;
    let (output, projection) = if prepared.is_some() {
        bald_ctf_write::write_recording_names(&merged, limits)
    } else {
        bald_ctf_write::write(&merged, limits).map(|output| (output, None))
    }
    .context("cannot serialize merged CTF")?;
    let labels = match (prepared, projection) {
        (Some(prepared), Some(projection)) => {
            bald_ctf_relabel::finish(prepared, &merged, &output, &projection.slots, input_usage, projection.usage)
                .ok()
                .flatten()
        }
        _ => None,
    };
    Ok(Some(Merged { bytes: output, sections, labels }))
}

fn symbol_kind(kind: u8) -> SymbolKind {
    match kind {
        bald_elf_types::STT_OBJECT => SymbolKind::Object,
        bald_elf_types::STT_FUNC => SymbolKind::Function,
        _ => SymbolKind::Other,
    }
}

fn ctf_limits() -> Result<Limits> {
    limits::read()
}

#[derive(Default)]
struct Dynamic<'a> {
    strings: Option<&'a [u8]>,
    symbols: Vec<Symbol<'a>>,
}

fn charge_name(left: &mut usize, name: &[u8]) -> Result<()> {
    *left = left.checked_sub(name.len().saturating_add(1)).context("CTF ELF symbol name budget exceeded")?;
    Ok(())
}

fn dynamic_metadata<'a>(file: FileRef<'a>, limits: Limits, names_left: &mut usize) -> Result<Dynamic<'a>> {
    let Some((index, header)) = file.sections.iter().enumerate().find(|(_, h)| h.sh_type == bald_elf_types::SHT_DYNSYM)
    else {
        return Ok(Dynamic::default());
    };
    let string_index = header.sh_link as usize;
    ensure!(
        file.sections.get(string_index).is_some_and(|h| h.sh_type == bald_elf_types::SHT_STRTAB),
        "invalid CTF dynamic string table"
    );
    let strings = file.section_bytes(string_index)?;
    ensure!(strings.len() <= limits.max_strings, "CTF dynamic string table limit exceeded");
    let data = file.section_bytes(index)?;
    let elf32 = file.elf32;
    let big = file.big_endian;
    let size = if elf32 { 16 } else { 24 };
    let stride = usize::try_from(header.sh_entsize).context("CTF dynamic symbol stride overflow")?;
    ensure!(stride >= size && data.len().is_multiple_of(stride), "invalid CTF dynamic symbol table");
    ensure!(data.len() / stride <= limits.max_references, "too many dynamic symbols for CTF");
    let mut symbols = Vec::with_capacity(data.len() / stride);
    for row in data.chunks_exact(stride) {
        let name = word(row, 0, big)? as usize;
        let tail = strings.get(name..).context("CTF dynamic symbol name is out of bounds")?;
        let end = tail.iter().position(|&byte| byte == 0).context("CTF dynamic symbol name is unterminated")?;
        charge_name(names_left, &tail[..end])?;
        let (info, shndx, value) = if elf32 {
            (row[12], half(row, 14, big)?, u64::from(word(row, 4, big)?))
        } else {
            let lo = word(row, 8, big)?;
            let hi = word(row, 12, big)?;
            let value = if big { (u64::from(lo) << 32) | u64::from(hi) } else { u64::from(lo) | (u64::from(hi) << 32) };
            (row[4], half(row, 6, big)?, value)
        };
        symbols.push(Symbol {
            name: &tail[..end],
            kind: symbol_kind(info & 0xf),
            defined: shndx != bald_elf_types::SHN_UNDEF,
            value,
        });
    }
    Ok(Dynamic { strings: Some(strings), symbols })
}

fn word(bytes: &[u8], at: usize, big: bool) -> Result<u32> {
    let value: [u8; 4] = bytes.get(at..at + 4).context("truncated CTF ELF symbol")?.try_into()?;
    Ok(if big { u32::from_be_bytes(value) } else { u32::from_le_bytes(value) })
}
fn half(bytes: &[u8], at: usize, big: bool) -> Result<u16> {
    let value: [u8; 2] = bytes.get(at..at + 2).context("truncated CTF ELF symbol")?.try_into()?;
    Ok(if big { u16::from_be_bytes(value) } else { u16::from_le_bytes(value) })
}

#[cfg(test)]
mod capture_tests;
