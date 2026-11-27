//! The `* Linker *` module lld-link adds to every PDB: the linker's compile
//! record, its environment block (working directory, program, PDB path and
//! command line) and one `S_SECTION` per image section, each followed by
//! the `S_COFFGROUP`s of its input section groups. Also the `Import:<dll>`
//! modules of import thunks.
use anyhow::{Context, Result};
use bald_pdb_model::{
    CoffGroup, ImportModule, begin_symbol_record, finish_symbol_record, hash_string_v1, push16, push32,
};

/// The module's name, as lld-link and link.exe write it.
pub const NAME: &str = "* Linker *";

/// What a DBI module's name says the module is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleKind<'a> {
    /// The linker's own `* Linker *` module.
    Linker,
    /// `Import:<dll>`: the import thunks of `dll`.
    Import(&'a str),
    /// An input object's.
    Object,
}

impl<'a> ModuleKind<'a> {
    const IMPORT: &'static str = "Import:";

    pub fn of(name: &'a str) -> Self {
        if name == NAME {
            Self::Linker
        } else if let Some(dll) = name.strip_prefix(Self::IMPORT) {
            Self::Import(dll)
        } else {
            Self::Object
        }
    }
}

impl ModuleKind<'_> {
    /// The DLL of an import-thunk module's `name`, its prefix in any case,
    /// as module names are matched against DLL names.
    pub fn import_dll_ignoring_case(name: &str) -> Option<&str> {
        let prefix = name.get(..Self::IMPORT.len())?;
        prefix.eq_ignore_ascii_case(Self::IMPORT).then(|| &name[Self::IMPORT.len()..])
    }
}

/// The name of `dll`'s import-thunk module.
pub fn import_module_name(dll: &str) -> String {
    format!("{}{dll}", ModuleKind::IMPORT)
}

/// What the environment block records, each as lld-link writes it.
#[derive(Clone, Copy, Debug)]
pub struct Environment<'a> {
    pub cwd: &'a str,
    pub exe: &'a str,
    pub pdb: &'a str,
    pub command: &'a str,
}

/// S_COMPILE3: lld's fillLinkerVerRecord(), language LINK, backend
/// 14.10.25019 (debuggers want an MSVC linker version), no frontend.
fn compile_record(out: &mut Vec<u8>, machine: u16) -> Result<()> {
    let record = begin_symbol_record(out, 0x113c);
    push32(out, 7);
    push16(out, codeview_machine(machine));
    for value in [0, 0, 0, 0, 14, 10, 25019, 0] {
        push16(out, value);
    }
    out.extend_from_slice(b"LLVM Linker\0");
    finish_symbol_record(out, record)
}

/// The module's symbols after its `S_OBJNAME`: `S_COMPILE3`, `S_ENVBLOCK`
/// and the image's sections (`image` may be empty, for none), each with
/// those of `groups` in it, in their order.
pub fn symbols(machine: u16, environment: &Environment<'_>, image: &[u8], groups: &[CoffGroup]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compile_record(&mut out, machine)?;
    // S_ENVBLOCK: a reserved byte, then name/value strings and an empty one.
    // A command line too long for one record (0xFF00 bytes) is cut short.
    let fixed = 4
        + 1
        + [environment.cwd, environment.exe, environment.pdb]
            .iter()
            .map(|value| bald_input_file_name::restore(value.as_bytes()).len() + 5)
            .sum::<usize>()
        + 6;
    let command = bald_input_file_name::restore(environment.command.as_bytes());
    let mut command_len = command.len().min(0xff00usize.saturating_sub(fixed));
    let text = if matches!(command, std::borrow::Cow::Borrowed(_)) {
        Some(environment.command)
    } else {
        std::str::from_utf8(&command).ok()
    };
    if let Some(text) = text {
        while !text.is_char_boundary(command_len) {
            command_len -= 1;
        }
    }
    let record = begin_symbol_record(&mut out, 0x113d);
    out.push(0);
    for field in ["cwd", environment.cwd, "exe", environment.exe, "pdb", environment.pdb] {
        out.extend_from_slice(&bald_input_file_name::restore(field.as_bytes()));
        out.push(0);
    }
    out.extend_from_slice(b"cmd\0");
    out.extend_from_slice(&command[..command_len]);
    out.extend_from_slice(&[0, 0]);
    finish_symbol_record(&mut out, record)?;
    for section in sections(image)? {
        section_record(&mut out, section.number, section.rva, section.length, section.characteristics, &section.name)?;
        for group in groups.iter().filter(|g| g.section == section.number) {
            group_record(&mut out, group)?;
        }
    }
    Ok(out)
}

/// S_SECTION, 4 KiB aligned as lld writes it.
pub fn section_record(
    out: &mut Vec<u8>,
    number: u16,
    rva: u32,
    length: u32,
    characteristics: u32,
    name: &[u8],
) -> Result<()> {
    let record = begin_symbol_record(out, 0x1136);
    push16(out, number);
    out.extend_from_slice(&[12, 0]);
    for value in [rva, length, characteristics] {
        push32(out, value);
    }
    out.extend_from_slice(name);
    out.push(0);
    finish_symbol_record(out, record)
}

pub fn group_record(out: &mut Vec<u8>, group: &CoffGroup) -> Result<()> {
    let record = begin_symbol_record(out, 0x1137);
    push32(out, group.size);
    push32(out, group.characteristics);
    push32(out, group.offset);
    push16(out, group.section);
    out.extend_from_slice(&group.name);
    out.push(0);
    finish_symbol_record(out, record)
}

/// An `Import:<dll>` module's symbols, as lld-link writes them: for each
/// thunk, `S_OBJNAME` (the DLL), `S_COMPILE3`, its `S_THUNK32` and an
/// `S_END` (the module writer links the scope).
pub fn import_symbols(machine: u16, module: &ImportModule) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for thunk in &module.thunks {
        thunk_symbols(&mut out, machine, &module.dll, thunk)?;
    }
    Ok(out)
}

/// One thunk's four records of an `Import:<dll>` module.
pub fn thunk_symbols(out: &mut Vec<u8>, machine: u16, dll: &str, thunk: &bald_pdb_model::ImportThunk) -> Result<()> {
    let record = begin_symbol_record(out, 0x1101);
    push32(out, 0);
    out.extend_from_slice(dll.as_bytes());
    out.push(0);
    finish_symbol_record(out, record)?;
    compile_record(out, machine)?;
    let record = begin_symbol_record(out, 0x1102);
    for _ in 0..3 {
        push32(out, 0); // parent, end, next
    }
    push32(out, thunk.offset);
    push16(out, thunk.section);
    push16(out, thunk.size);
    out.push(0); // THUNK_ORDINAL::NOTYPE, lld's "standard"
    out.extend_from_slice(thunk.name.as_slice());
    out.push(0);
    finish_symbol_record(out, record)?;
    let record = begin_symbol_record(out, 0x0006);
    finish_symbol_record(out, record)
}

/// The DBI's EC name table holding the PDB path, which the linker module
/// names by its offset, 1.
pub fn ec_names(pdb: &str) -> Vec<u8> {
    let pdb = bald_input_file_name::restore(pdb.as_bytes());
    let mut buffer = vec![0];
    buffer.extend_from_slice(&pdb);
    buffer.push(0);
    // NMT's growth from one bucket: two after the first string.
    let mut buckets = [0u32; 2];
    buckets[hash_string_v1(&pdb) as usize % 2] = 1;
    let mut out = Vec::new();
    push32(&mut out, 0xeffe_effe);
    push32(&mut out, 1);
    push32(&mut out, buffer.len() as u32);
    out.extend_from_slice(&buffer);
    push32(&mut out, 2);
    for bucket in buckets {
        push32(&mut out, bucket);
    }
    push32(&mut out, 1);
    out
}

/// lld's toCodeViewMachine().
fn codeview_machine(machine: u16) -> u16 {
    match machine {
        0x8664 => 0xd0, // X64
        0xaa64 => 0xf6, // ARM64
        0x01c4 => 0xf4, // ARMNT
        0x014c => 0x03, // Intel80386
        _ => 0xffff,    // Unknown
    }
}

struct Section {
    number: u16,
    rva: u32,
    length: u32,
    characteristics: u32,
    name: Vec<u8>,
}

/// The image's sections, long names (`/4`) read from its string table.
fn sections(image: &[u8]) -> Result<Vec<Section>> {
    if image.is_empty() {
        return Ok(Vec::new());
    }
    let u16_at = |at: usize| -> Result<u16> {
        Ok(u16::from_le_bytes(image.get(at..at + 2).context("truncated image")?.try_into()?))
    };
    let u32_at = |at: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(image.get(at..at + 4).context("truncated image")?.try_into()?))
    };
    let pe = u32_at(0x3c)? as usize;
    let count = usize::from(u16_at(pe + 6)?);
    let strings = (u32_at(pe + 12)? as usize).checked_add(u32_at(pe + 16)? as usize * 18);
    let start = pe + 24 + usize::from(u16_at(pe + 20)?);
    let mut sections = Vec::with_capacity(count);
    for index in 0..count {
        let at = start + index * 40;
        let raw = image.get(at..at + 8).context("truncated section header")?;
        let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(8)];
        let long = raw
            .strip_prefix(b"/")
            .and_then(|offset| std::str::from_utf8(offset).ok()?.parse::<usize>().ok())
            .zip(strings.filter(|&table| table != 0))
            .and_then(|(offset, table)| {
                let name = image.get(table + offset..)?;
                Some(&name[..name.iter().position(|&b| b == 0)?])
            });
        sections.push(Section {
            number: u16::try_from(index + 1)?,
            rva: u32_at(at + 12)?,
            length: u32_at(at + 8)?,
            characteristics: u32_at(at + 36)?,
            name: long.unwrap_or(raw).to_vec(),
        });
    }
    Ok(sections)
}

/// lld's quote() of a command line: words joined by spaces, a word with a
/// space or quote quoted, its quotes doubled.
pub fn command_line<S: AsRef<str>>(args: &[S]) -> String {
    let mut out = String::new();
    for arg in args {
        let arg = arg.as_ref();
        if !out.is_empty() {
            out.push(' ');
        }
        if memchr::memchr2(b' ', b'"', arg.as_bytes()).is_some() {
            out.push('"');
            // Reserve the original bytes before doubling quotes directly into
            // the result, so quote-dense arguments need only bounded growth.
            out.reserve(arg.len());
            let mut rest = arg;
            while let Some((before, after)) = rest.split_once('"') {
                out.push_str(before);
                out.push_str("\"\"");
                rest = after;
            }
            out.push_str(rest);
            out.push('"');
        } else {
            out.push_str(arg);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_quote_as_lld_does() {
        assert_eq!(command_line(&["/out:a b.exe", "x\"y", "c.obj"]), "\"/out:a b.exe\" \"x\"\"y\" c.obj");
    }

    #[test]
    fn records_are_aligned_and_well_formed() {
        let environment = Environment { cwd: "/w", exe: "/bin/lld-link", pdb: "/w/a.pdb", command: "a.obj" };
        let bytes = symbols(0x8664, &environment, &[], &[]).unwrap();
        let mut at = 0;
        let mut kinds = Vec::new();
        while at < bytes.len() {
            let len = usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]])) + 2;
            assert_eq!(len % 4, 0);
            kinds.push(u16::from_le_bytes([bytes[at + 2], bytes[at + 3]]));
            at += len;
        }
        assert_eq!(kinds, [0x113c, 0x113d]);
        // S_COMPILE3's machine follows lld: i386 is CV_CFL_80386.
        let i386 = symbols(0x014c, &environment, &[], &[]).unwrap();
        assert_eq!(u16::from_le_bytes([i386[8], i386[9]]), 0x03);
        // A command line past the record limit is cut to fill it exactly.
        let command = "/x".repeat(40_000);
        let long = Environment { command: &command, ..environment };
        let bytes = symbols(0x8664, &long, &[], &[]).unwrap();
        let at = usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) + 2;
        assert_eq!(u16::from_le_bytes([bytes[at], bytes[at + 1]]), 0xfefe);
        assert_eq!(bytes.len(), at + 0xff00);
        assert!(bytes.ends_with(b"x/x/\0\0"));
        let names = ec_names("/w/a.pdb");
        assert_eq!(&names[12..22], b"\0/w/a.pdb\0");
    }
}
