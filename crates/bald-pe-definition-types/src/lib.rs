//! Byte-preserving PE module-definition data and image naming.
use bald_pe_export_request::ExportRequest;
use bstr::{BStr, BString, ByteSlice};

#[derive(Debug, Default, Eq, PartialEq)]
pub struct ModuleDefinition {
    pub name: Option<BString>,
    pub library: bool,
    /// Nonzero DEF fields override command-line/default settings.
    pub image_base: Option<u64>,
    pub stack: Option<(u64, Option<u64>)>,
    pub heap: Option<(u64, Option<u64>)>,
    pub image_version: Option<(u16, u16)>,
    /// GNU's `DESCRIPTION`, which only `--output-def` writes.
    pub description: Option<BString>,
    /// GNU `SECTIONS` entries, for `--output-def`; they also apply as directives.
    pub sections: Vec<DefSection>,
    pub exports: Vec<ExportRequest>,
    pub excluded_symbols: Vec<Vec<u8>>,
    pub directives: Vec<String>,
    pub imports: Vec<DefImport>,
}
/// A `SECTIONS` entry: name, `CLASS`, and its attributes as `RWES` letters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefSection {
    pub name: BString,
    pub class: Option<BString>,
    pub flags: String,
}
/// GNU IMPORTS: [internal=] module[.ext].(name|ordinal) [==its_name].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefImport {
    /// The name the link refers to it by; the import's own name if none.
    pub internal: Option<BString>,
    pub module: BString,
    pub name: Option<BString>,
    pub ordinal: Option<u16>,
    pub its_name: Option<BString>,
}
impl DefImport {
    pub fn symbol(&self) -> &BStr {
        (self.internal.as_ref().map(|s| s.as_bstr())).or(self.name.as_ref().map(|s| s.as_bstr())).unwrap_or_default()
    }
}
impl ModuleDefinition {
    /// GNU adds exports and imports across DEF files; scalar directives use
    /// the last file that specifies them.
    pub fn merge(&mut self, mut next: Self) {
        if next.name.is_some() {
            self.name = next.name;
            self.library = next.library;
        }
        if next.image_base.is_some() {
            self.image_base = next.image_base;
        }
        if next.stack.is_some() {
            self.stack = next.stack;
        }
        if next.heap.is_some() {
            self.heap = next.heap;
        }
        if next.image_version.is_some() {
            self.image_version = next.image_version;
        }
        if next.description.is_some() {
            self.description = next.description;
        }
        self.sections.append(&mut next.sections);
        self.exports.append(&mut next.exports);
        self.excluded_symbols.append(&mut next.excluded_symbols);
        self.directives.append(&mut next.directives);
        self.imports.append(&mut next.imports);
    }

    /// What GNU ld's `--output-def` writes between the `LIBRARY` line and
    /// `EXPORTS` (pe-dll.c's pe_dll_generate_def_file).
    pub fn gnu_output_def_header(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(description) = &self.description {
            out.extend_from_slice(b"DESCRIPTION ");
            quote_into(&mut out, description, true);
            out.push(b'\n');
        }
        if let Some((major, minor)) = self.image_version {
            out.extend(format!("VERSION {major}.{minor}\n").bytes());
        }
        if self.stack.is_some() || self.heap.is_some() {
            out.push(b'\n');
        }
        for (keyword, value) in [("STACKSIZE", self.stack), ("HEAPSIZE", self.heap)] {
            match value {
                Some((reserve, Some(commit))) => out.extend(format!("{keyword} {reserve:#x},{commit:#x}\n").bytes()),
                Some((reserve, None)) => out.extend(format!("{keyword} {reserve:#x}\n").bytes()),
                None => {}
            }
        }
        if !self.sections.is_empty() {
            out.extend_from_slice(b"\nSECTIONS\n\n");
        }
        for section in &self.sections {
            out.extend_from_slice(b"    ");
            quote_into(&mut out, &section.name, false);
            if let Some(class) = &section.class {
                out.extend_from_slice(b" CLASS ");
                quote_into(&mut out, class, false);
            }
            for (letter, word) in [('R', " READ"), ('W', " WRITE"), ('E', " EXECUTE"), ('S', " SHARED")] {
                if section.flags.contains(letter) {
                    out.extend_from_slice(word.as_bytes());
                }
            }
            out.push(b'\n');
        }
        out
    }
    /// The output lld-link names after `name` when the command line has no
    /// `/OUT`: `name` itself, directory included, with `.dll` for a
    /// `LIBRARY` or `.exe` for a `NAME` unless its file name has an
    /// extension.
    pub fn output_name(&self) -> Option<BString> {
        let name = self.name.as_ref()?;
        let base = name.rsplit(|&b| b == b'/' || cfg!(windows) && b == b'\\').next()?;
        let mut result = name.clone();
        if !base.contains(&b'.') {
            result.extend_from_slice(if self.library { b".dll" } else { b".exe" });
        }
        Some(result)
    }
    /// The DLL name `name` gives the import library, without its
    /// directory. lld-link's takes `.dll` (for a DLL) or `.exe` without an
    /// extension, and drops the directory as the host's paths do
    /// (`sys::path::filename`, so `\\` only on Windows); GNU ld's, which
    /// names the export directory too, drops a directory after either
    /// separator and takes `.dll` for a `LIBRARY` or `.exe` for a `NAME`
    /// (def_image_name).
    pub fn image_name(&self, gnu: bool, dll: bool) -> Option<BString> {
        let name = self.name.as_ref()?;
        let base = name.rsplit(|&b| b == b'/' || (gnu || cfg!(windows)) && b == b'\\').next()?;
        let mut result = BString::from(base);
        if !base.contains(&b'.') {
            result.extend_from_slice(if if gnu { self.library } else { dll } { b".dll" } else { b".exe" });
        }
        Some(result)
    }
}

/// Apply DEF sizes, preserving GNU explicit zero commits.
pub fn override_sizes(sizes: Option<(u64, Option<u64>)>, reserve: &mut u64, commit: &mut u64, zero_commit: bool) {
    let Some((new_reserve, new_commit)) = sizes else {
        return;
    };
    if new_reserve != 0 {
        *reserve = new_reserve;
    }
    if let Some(new_commit) = new_commit.filter(|&value| zero_commit || value != 0) {
        *commit = new_commit;
    }
}

/// pe-dll.c's quoteput: quoted (with `"` and `\\` escaped) when asked or
/// when `text` holds a quote, backslash, space, comma or semicolon.
fn quote_into(out: &mut Vec<u8>, text: &[u8], quote: bool) {
    let quote =
        quote || text.iter().any(|b| matches!(b, b'\'' | b'"' | b'\\' | b',' | b';') || b.is_ascii_whitespace());
    if !quote {
        out.extend_from_slice(text);
        return;
    }
    out.push(b'"');
    for &byte in text {
        if matches!(byte, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.push(b'"');
}
