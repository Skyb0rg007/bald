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
    pub exports: Vec<ExportRequest>,
    pub excluded_symbols: Vec<Vec<u8>>,
    pub directives: Vec<String>,
    pub imports: Vec<DefImport>,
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
        (self.internal.as_ref().map(|s| s.as_bstr()))
            .or(self.name.as_ref().map(|s| s.as_bstr()))
            .unwrap_or_default()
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
        self.exports.append(&mut next.exports);
        self.excluded_symbols.append(&mut next.excluded_symbols);
        self.directives.append(&mut next.directives);
        self.imports.append(&mut next.imports);
    }

    /// The output lld-link names after `name` when the command line has no
    /// `/OUT`: `name` itself, directory included, with `.dll` for a
    /// `LIBRARY` or `.exe` for a `NAME` unless its file name has an
    /// extension.
    pub fn output_name(&self) -> Option<BString> {
        let name = self.name.as_ref()?;
        let base = name
            .rsplit(|&b| b == b'/' || cfg!(windows) && b == b'\\')
            .next()?;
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
        let base = name
            .rsplit(|&b| b == b'/' || (gnu || cfg!(windows)) && b == b'\\')
            .next()?;
        let mut result = BString::from(base);
        if !base.contains(&b'.') {
            result.extend_from_slice(if if gnu { self.library } else { dll } {
                b".dll"
            } else {
                b".exe"
            });
        }
        Some(result)
    }
}

/// Apply DEF sizes, preserving GNU explicit zero commits.
pub fn override_sizes(
    sizes: Option<(u64, Option<u64>)>,
    reserve: &mut u64,
    commit: &mut u64,
    zero_commit: bool,
) {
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
