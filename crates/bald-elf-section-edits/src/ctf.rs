//! Native CTF metadata linking. Ordinary links allocate no CTF state.
use anyhow::{Context, Result, ensure};
use bald_ctf_link::Input;
use bald_ctf_read::read_with_usage;
use bald_ctf_types::{Limits, ReadContext, Symbol, SymbolKind};
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;

pub fn merge<'link>(storage: &'link LinkStorage, files: &mut [FileRef<'link>]) -> Result<()> {
    if !files.iter().any(|file| file.name_flags.ctf()) {
        return Ok(());
    }
    let limits = limits_with(|name| std::env::var_os(name))?;
    let mut sections = Vec::new();
    for (fi, file) in files.iter().enumerate().filter(|(_, file)| file.name_flags.ctf()) {
        for (si, header) in file.sections.iter().enumerate() {
            if file.section_name(header) == b".ctf" && header.sh_flags & bald_elf_types::SHF_EXCLUDE == 0 {
                ensure!(sections.len() < limits.max_dictionaries, "CTF section count limit exceeded");
                sections.push((fi, si));
            }
        }
    }
    if sections.is_empty() {
        return Ok(());
    }
    let mut remaining = limits;
    let mut metadata_names_left = limits.max_strings;
    let mut inputs = Vec::with_capacity(sections.len());
    for &(fi, si) in &sections {
        let file = files[fi];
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
        let (mut container, used) = read_with_usage(file.section_bytes(si)?, context, remaining)
            .with_context(|| format!("{}: cannot decode CTF", file.name))?;
        // Raw dictionaries inherit their data model from the containing ELF.
        if container.model == 0 {
            container.model = if file.elf32 { 1 } else { 2 };
        }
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
        inputs.push(Input { name: file.name.as_bytes().to_vec(), container });
    }
    let merged = bald_ctf_link::merge(inputs, limits).context("cannot merge CTF dictionaries")?;
    let output = bald_ctf_write::write(&merged, limits).context("cannot serialize merged CTF")?;
    let bytes = storage.with_arena(|arena| arena.copy_slice(&output));
    for (index, &(fi, si)) in sections.iter().enumerate() {
        let mut object = (*files[fi]).clone();
        let mut headers = object.sections.to_vec();
        let replacement: &'link [u8] = if index == 0 { bytes } else { &[] };
        object.copied_bytes = object.copied_bytes.saturating_sub(headers[si].sh_size) + replacement.len() as u64;
        headers[si].sh_size = replacement.len() as u64;
        let mut data = object.decompressed.cloned().unwrap_or_default();
        data.insert(si as u32, (replacement, 1));
        // SAFETY: these collections and ObjectFile only borrow link-owned
        // storage, and their destructors do not access the borrowed contents.
        unsafe {
            object.decompressed = Some(storage.retain_borrowed(data));
            object.sections = storage.retain_borrowed(headers);
            files[fi] = storage.retain_borrowed(object);
        }
    }
    Ok(())
}

fn symbol_kind(kind: u8) -> SymbolKind {
    match kind {
        bald_elf_types::STT_OBJECT => SymbolKind::Object,
        bald_elf_types::STT_FUNC => SymbolKind::Function,
        _ => SymbolKind::Other,
    }
}

fn limits_with(mut get: impl FnMut(&str) -> Option<std::ffi::OsString>) -> Result<Limits> {
    let mut limits = Limits::default();
    for (name, target) in [
        ("BALD_CTF_MAX_BYTES", &mut limits.max_bytes),
        ("BALD_CTF_MAX_STRINGS", &mut limits.max_strings),
        ("BALD_CTF_MAX_TYPES", &mut limits.max_types),
        ("BALD_CTF_MAX_REFERENCES", &mut limits.max_references),
        ("BALD_CTF_MAX_DICTIONARIES", &mut limits.max_dictionaries),
    ] {
        if let Some(value) = get(name) {
            let value = value.to_str().with_context(|| format!("{name} must be a positive integer"))?;
            *target = value.parse().with_context(|| format!("{name} must be a positive integer that fits usize"))?;
            ensure!(*target != 0, "{name} must be a positive integer");
        }
    }
    ensure!(limits.max_types < 0x8000_0000, "BALD_CTF_MAX_TYPES exceeds the CTF type ID range");
    Ok(limits)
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
mod tests {
    use super::limits_with;
    #[test]
    fn ctf_budget_overrides_are_independent_and_checked() {
        let defaults = limits_with(|_| None).unwrap();
        let larger = limits_with(|name| (name == "BALD_CTF_MAX_TYPES").then(|| "2000000".into())).unwrap();
        assert_eq!(larger.max_types, 2_000_000);
        assert_eq!(larger.max_bytes, defaults.max_bytes);
        assert_eq!(larger.max_strings, defaults.max_strings);
        for value in ["", "0", "-1", "NaN", "2147483648", "999999999999999999999999"] {
            assert!(limits_with(|name| (name == "BALD_CTF_MAX_TYPES").then(|| value.into())).is_err());
        }
        assert!(limits_with(|name| (name == "BALD_CTF_MAX_BYTES").then(|| "0".into())).is_err());
    }
}
