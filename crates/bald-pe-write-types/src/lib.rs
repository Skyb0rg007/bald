//! Shared PE writer output records.
pub mod bounds;
mod native;
pub mod pdb;

use bstr::{BStr, BString, ByteSlice};
bald_id::define_u32_id! {
    #[derive(Default)]
    /// Identity of an output section within one PE link.
    pub struct OutputSectionId;
}
bald_id::define_u32_id! { pub struct ObjectId; }
bald_id::define_u32_id! { pub struct InputSectionId; }
bald_id::define_u32_id! { pub struct RelocationId; }

/// Object-qualified identity of one COFF input section.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InputSectionRef {
    object: ObjectId,
    section: InputSectionId,
}

impl InputSectionRef {
    #[inline]
    const fn new(object: ObjectId, section: InputSectionId) -> Self {
        Self { object, section }
    }

    #[inline]
    pub const fn from_indices_unchecked(object: usize, section: usize) -> Self {
        Self::new(ObjectId::from_usize_unchecked(object), InputSectionId::from_usize_unchecked(section))
    }

    #[inline]
    pub const fn object(self) -> ObjectId {
        self.object
    }

    #[inline]
    pub const fn section(self) -> InputSectionId {
        self.section
    }
}

const _: [(); 8] = [(); std::mem::size_of::<InputSectionRef>()];

/// Stable identity of one relocation site within the current PE link.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RelocationSite {
    input: InputSectionRef,
    relocation: RelocationId,
}

impl RelocationSite {
    #[inline]
    const fn new(input: InputSectionRef, relocation: RelocationId) -> Self {
        Self { input, relocation }
    }

    #[inline]
    pub const fn from_indices_unchecked(object: usize, section: usize, relocation: usize) -> Self {
        Self::new(
            InputSectionRef::from_indices_unchecked(object, section),
            RelocationId::from_usize_unchecked(relocation),
        )
    }
}

const _: [(); 12] = [(); std::mem::size_of::<RelocationSite>()];

/// An ARM64 range-extension thunk a branch goes through: its 12-byte slot
/// in an output section. Branches to one target share a slot, and exactly
/// one of them writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeThunk {
    pub out: OutputSectionId,
    pub off: u64,
    // Branch addends are multiples of four; bit zero records the writer.
    // This keeps the slot the same size as the old (out, off, write) record.
    addend_and_write: i32,
}
impl RangeThunk {
    #[inline]
    pub fn new(out: OutputSectionId, off: u64, addend: i32, write: bool) -> Self {
        debug_assert_eq!(addend & 3, 0);
        Self { out, off, addend_and_write: addend | i32::from(write) }
    }
    #[inline]
    pub fn addend(self) -> i64 {
        i64::from(self.addend_and_write & !1)
    }
    #[inline]
    pub fn writes(self) -> bool {
        self.addend_and_write & 1 != 0
    }
}
const _: [(); 16] = [(); std::mem::size_of::<RangeThunk>()];

/// GNU ld's i386 stdcall export options.
#[derive(Clone, Copy, Debug)]
pub struct StdcallExports {
    /// `--kill-at`: export `name@N` as `name`.
    pub kill_at: bool,
    /// `--add-stdcall-alias`: export `name@N` as `name` too.
    pub add_alias: bool,
    /// `--enable-stdcall-fixup` (the default): an export of `name` may
    /// name the only `_name@N` defined, and undefined references resolve
    /// to their stdcall or cdecl counterparts.
    pub fixup: bool,
    /// Warn of each reference fixed up, unless `--enable-stdcall-fixup`
    /// asked for the fixups.
    pub fixup_warnings: bool,
    /// lld-link: `/EXPORT:` directives name symbols as MSVC writes them
    /// (`_add`, `_mul@8`), and the export is lld-link's undecorate() of it.
    pub msvc: bool,
    /// lld-link's MinGW mode (`-lldmingw`): i386 exports, `.drectve` ones
    /// included, name C symbols, and `@N` alone decorates no name.
    pub mingw: bool,
    /// GNU ld's `--warn-duplicate-exports`: say which exports merged.
    pub warn_duplicates: bool,
}

/// GNU ld's `--kill-at` name of a stdcall or fastcall C name (`mul@8` and
/// `@fm@8` are `mul` and `fm`, pe-dll.c's `lead_at`); C++ names and names
/// without an `@N` suffix have none.
pub fn kill_at(name: &str) -> Option<&str> {
    std::str::from_utf8(kill_at_bytes(name.as_bytes())?).ok()
}
pub fn kill_at_bytes(name: &[u8]) -> Option<&[u8]> {
    if name.starts_with(b"?") {
        return None;
    }
    let name = name.strip_prefix(b"@").unwrap_or(name);
    let at = name.iter().position(|&b| b == b'@')?;
    let (plain, size) = (&name[..at], &name[at + 1..]);
    let size = size.strip_prefix(b"@").unwrap_or(size);
    (!plain.is_empty() && !size.is_empty() && size.iter().all(u8::is_ascii_digit)).then_some(plain)
}

/// lld-link's findMangle(): the decorated definition standing for the
/// undefined `name` (on i386 the C symbol, `_x`), first match first. On
/// i386 that is a stdcall `_x@`, fastcall `@x@`, vectorcall `x@@` or C++
/// `?x@@Y` function, elsewhere only the C++ one. `gnu` keeps to GNU ld's
/// stdcall fixup, which knows the stdcall and fastcall spellings only.
pub fn find_mangle<'a, I>(name: &str, i386: bool, gnu: bool, defined: I) -> Option<&'a [u8]>
where
    I: IntoIterator<Item = &'a [u8]>,
    I::IntoIter: Clone,
{
    find_mangle_bytes(name.as_bytes(), i386, gnu, defined)
}
pub fn find_mangle_bytes<'a, I>(name: &[u8], i386: bool, gnu: bool, defined: I) -> Option<&'a [u8]>
where
    I: IntoIterator<Item = &'a [u8]>,
    I::IntoIter: Clone,
{
    let defined = defined.into_iter();
    if !i386 && gnu {
        return None;
    }
    let c_name = if i386 { name.strip_prefix(b"_")? } else { name };
    let mut short = [0u8; 64];
    let mut long = Vec::new();
    let mut find = |head: &[u8], body: &[u8], tail: &[u8]| {
        let size = head.len() + body.len() + tail.len();
        let prefix = if size <= short.len() {
            &mut short[..size]
        } else {
            if long.capacity() == 0 {
                // Every spelling fits this upper bound; later probes reuse it.
                long.reserve_exact(name.len() + 4);
            }
            long.resize(size, 0);
            long.as_mut_slice()
        };
        let middle = head.len() + body.len();
        prefix[..head.len()].copy_from_slice(head);
        prefix[head.len()..middle].copy_from_slice(body);
        prefix[middle..].copy_from_slice(tail);
        defined.clone().find(|symbol| symbol.starts_with(prefix))
    };
    if !i386 {
        return find(b"?", name, b"@@Y");
    }
    find(b"", name, b"@").or_else(|| find(b"@", c_name, b"@")).or_else(|| {
        if gnu {
            return None;
        }
        find(b"", c_name, b"@@").or_else(|| find(b"?", c_name, b"@@Y"))
    })
}

/// Whether lld-link (not MinGW) takes an i386 export's name as a symbol
/// already, without the C name's leading `_` (its isDecorated()): a C++
/// name, or one with an `@` (stdcall `mul@8`, fastcall, vectorcall).
pub fn msvc_decorated(name: &[u8]) -> bool {
    name.starts_with(b"?") || name.contains(&b'@')
}

/// lld-link's isDecorated(): [`msvc_decorated`], but in MinGW mode a
/// stdcall `mul@8` is a C name too; fastcall `@x@N`, vectorcall `x@@N` and
/// C++ names stay decorated.
pub fn lld_decorated(name: &[u8], mingw: bool) -> bool {
    if !mingw {
        return msvc_decorated(name);
    }
    name.starts_with(b"?") || name.starts_with(b"@") || name.windows(2).any(|pair| pair == b"@@")
}

/// MSVC's `_add` exports `add`; stdcall, fastcall and C++ retain decoration.
pub fn undecorate_export(symbol: &str) -> &str {
    std::str::from_utf8(undecorate_export_bytes(symbol.as_bytes())).unwrap()
}
pub fn undecorate_export_bytes(symbol: &[u8]) -> &[u8] {
    match symbol.strip_prefix(b"_") {
        Some(name) if !name.contains(&b'@') => name,
        _ => symbol,
    }
}

impl Default for StdcallExports {
    fn default() -> Self {
        Self {
            kill_at: false,
            add_alias: false,
            fixup: true,
            fixup_warnings: true,
            msvc: false,
            mingw: false,
            warn_duplicates: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExportSymbol {
    pub name: BString,
    /// The local symbol it exports, unless it forwards: an i386 import
    /// library names its import by it.
    pub symbol: Option<BString>,
    pub ordinal: u16,
    /// Whether the request named `ordinal`; lld-link's import library
    /// gives others a hint of 0.
    pub explicit_ordinal: bool,
    pub is_data: bool,
    /// Omit this export from the name-pointer table; consumers bind by ordinal.
    pub noname: bool,
    /// Keep the DLL export but omit it from generated import libraries.
    pub private: bool,
    /// lld-link's CONSTANT: an IMPORT_OBJECT_CONST member.
    pub is_constant: bool,
    /// Loader destination for a forwarded export (`MODULE.symbol`).
    pub forwarder: Option<BString>,
    /// The names it goes by besides `name`, which still names import
    /// libraries' symbols.
    pub renames: Option<Box<ExportRenames>>,
}

impl ExportSymbol {
    pub fn export_as(&self) -> Option<&BStr> {
        self.renames.as_ref()?.export_as.as_ref().map(|s| s.as_bstr())
    }

    pub fn import_name(&self) -> Option<&BStr> {
        self.renames.as_ref()?.import_name.as_ref().map(|s| s.as_bstr())
    }

    pub fn mangled_from(&self) -> Option<&BStr> {
        self.renames.as_ref()?.mangled_from.as_ref().map(|s| s.as_bstr())
    }

    pub fn unprefixed(&self) -> bool {
        self.renames.as_ref().is_some_and(|renames| renames.unprefixed)
    }
}

/// The names an export goes by besides its own. Few exports have any, so
/// they are boxed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExportRenames {
    /// Import libraries use the C name after `--kill-at`, regardless of the
    /// decorated definition retained for image address resolution.
    pub killed: bool,
    /// EXPORTAS (lld-link 23), or a GNU-style `.def` file's
    /// `name == other`: the name the export table lists instead, and the
    /// one import libraries import.
    pub export_as: Option<BString>,
    /// lld-link's `.def` `name == other`: the name import libraries
    /// import, where the export table lists the export's own.
    pub import_name: Option<BString>,
    /// lld-link: the symbol the export's target named (on i386 with the
    /// C name's `_`), where findMangle() found a decorated one for it
    /// instead (`std` names `_std`, found as `_std@4`).
    pub mangled_from: Option<BString>,
    /// lld-link on i386: the export's name, as its import library takes
    /// it, has no `_` added: a `.drectve` export, named as written, or one
    /// whose target is a symbol without the `_`.
    pub unprefixed: bool,
}

/// How many of the objects `names` lists, from the first, are the ones Bald
/// makes for the command line's directives (`/include`, `/alternatename`,
/// the `/delayload` helper ...) and for `--defsym`. They lead the object
/// list; lld-link and GNU ld have no such objects, so a PDB has no module
/// for them, and object `i`'s module is the PDB's object module
/// `i - pdb_hidden_objects(..)`.
pub fn pdb_hidden_objects<'a>(names: impl IntoIterator<Item = &'a str>) -> usize {
    names.into_iter().take_while(|name| matches!(*name, "<command line>" | "<defsym>")).count()
}

/// Whether lld-link's pdbMakeAbsolute() leaves `name` as it is: absolute in
/// POSIX or Windows style, or empty.
pub fn is_absolute_pdb_path(name: &str) -> bool {
    if name.starts_with('\0') {
        return native::is_absolute(&bald_input_file_name::decode(name));
    }
    let bytes = name.as_bytes();
    let windows_absolute =
        (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
            || name.starts_with("\\\\");
    name.is_empty() || windows_absolute || name.starts_with('/')
}

/// lld-link's pdbMakeAbsolute() of a relative `path` under `base` (its
/// `/PDBSOURCEPATH`, or the working directory): `base` is a POSIX path if
/// it starts with `/` and a Windows one otherwise; the result is joined,
/// given that style's separators, and has `.` and `..` resolved. Absolute
/// paths stay as they are.
pub fn pdb_absolute_path(base: &str, path: &str) -> String {
    if base.contains('\0') || path.contains('\0') {
        return native::absolute(base, path);
    }
    if is_absolute_pdb_path(path) {
        return path.to_owned();
    }
    let windows = !base.starts_with('/');
    let separator = if windows { "\\" } else { "/" };
    let joined = format!("{base}/{path}");
    // A network root (`\\server`, `//server`) is one root component, as
    // in LLVM's root_name: keep both its separators.
    let is_separator = |b: u8| matches!(b, b'/' | b'\\');
    let bytes = joined.as_bytes();
    let unc = bytes.len() > 2 && is_separator(bytes[0]) && is_separator(bytes[1]) && !is_separator(bytes[2]);
    let (server, rest) = if unc {
        let end = joined[2..].find(['/', '\\']).map_or(joined.len(), |i| i + 2);
        (&joined[2..end], &joined[end..])
    } else {
        ("", joined.as_str())
    };
    let mut parts: Vec<&str> = if unc { vec![""] } else { Vec::new() };
    for part in rest.split(['/', '\\']) {
        if part == "." || (part.is_empty() && !parts.is_empty()) {
            continue;
        }
        if part == ".." && parts.last().is_some_and(|p| !matches!(*p, "" | "..") && !p.ends_with(':')) {
            parts.pop();
        } else if part != ".." || !parts.last().is_some_and(|p| p.is_empty() || p.ends_with(':')) {
            parts.push(part);
        }
    }
    let mut out = parts.join(separator);
    // A root alone (`/`, `C:`) keeps its separator.
    if parts.len() == 1 && (parts[0].is_empty() || parts[0].ends_with(':')) {
        out.push_str(separator);
    }
    if unc {
        out.insert_str(0, &format!("{separator}{separator}{server}"));
    }
    out
}

/// A PDB input name relative to the link's working directory, with dots resolved.
pub fn pdb_working_path(path: &str) -> String {
    let native = bald_input_file_name::path(path);
    if is_absolute_pdb_path(path) && !native.is_absolute() {
        return path.to_owned();
    }
    let Ok(absolute) = std::path::absolute(native.as_ref()) else {
        return path.to_owned();
    };
    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        use std::path::Component;
        match component {
            Component::ParentDir if matches!(normalized.components().next_back(), Some(Component::Normal(_))) => {
                normalized.pop();
            }
            Component::ParentDir if normalized.has_root() => {}
            other @ (Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir
            | Component::Normal(_)) => {
                normalized.push(other.as_os_str());
            }
        }
    }
    bald_input_file_name::of_path(&normalized).into_owned()
}

/// A patch's module's source names as a full link writes them: relative
/// ones made absolute under `/PDBSOURCEPATH` (`source_path`) or else the
/// working directory.
pub fn absolute_sources(module: &mut bald_pdb_model::Module<'_>, source_path: Option<&str>) {
    let cwd = || std::env::current_dir().ok().map(|d| bald_input_file_name::of_path(&d).into_owned());
    if let Some(base) = source_path.map(str::to_owned).or_else(cwd) {
        let names = module.sources.iter_mut();
        for name in names.chain(module.checksum_names.iter_mut().map(|(_, name)| name)) {
            *name = pdb_absolute_path(&base, name);
        }
    }
}

/// A module a patch adds, named as a full link names it (`absolute_sources`,
/// and lld-link's DBI names: an archive member, of one of `archives`, is its
/// member name and the absolute archive path; any other object its absolute
/// path for both).
pub fn name_as_full_link<'a>(
    module: &mut bald_pdb_model::Module<'_>,
    archives: impl IntoIterator<Item = &'a str>,
    source_path: Option<&str>,
) {
    absolute_sources(module, source_path);
    let absolute = |path: &str| match source_path {
        Some(base) => pdb_absolute_path(base, path),
        None => pdb_working_path(path),
    };
    let member = archives.into_iter().find_map(|archive| {
        let member = module.name.strip_prefix(archive)?.strip_prefix('(')?;
        Some((member.strip_suffix(')')?.to_owned(), absolute(archive)))
    });
    module.dbi_name = Some(member.unwrap_or_else(|| (absolute(&module.name), absolute(&module.name))));
}

/// PDB command options with native argv transport consumed before persistence.
pub fn pdb_command_line<'a>(args: impl Iterator<Item = &'a str>, keep: impl Fn(&&str) -> bool) -> String {
    native::command_line(args, keep)
}

/// `/LINKREPROFULLPATHRSP`: absolute native input paths, Windows-quoted.
pub fn full_path_rsp(paths: &[std::path::PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        if path.as_os_str().as_encoded_bytes().starts_with(b"<") {
            continue;
        }
        let path = std::path::absolute(path).unwrap_or_else(|_| path.clone());
        out.push(b'"');
        let mut slashes = 0;
        for &byte in path.as_os_str().as_encoded_bytes() {
            if byte == b'\\' {
                slashes += 1;
                continue;
            }
            out.extend(std::iter::repeat_n(b'\\', if byte == b'"' { slashes * 2 + 1 } else { slashes }));
            slashes = 0;
            out.push(byte);
        }
        out.extend(std::iter::repeat_n(b'\\', slashes * 2));
        out.extend_from_slice(b"\"\n");
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn pdb_paths_follow_lld_link() {
        use super::pdb_absolute_path as path;
        assert_eq!(path("C:\\src", "sub/a.obj"), "C:\\src\\sub\\a.obj");
        assert_eq!(path("C:\\src\\", "./x/../a.c"), "C:\\src\\a.c");
        assert_eq!(path("/src/x", "sub\\r.obj"), "/src/x/sub/r.obj");
        assert_eq!(path("/src", "../../a.c"), "/a.c");
        assert_eq!(path("C:\\src", "D:\\abs.c"), "D:\\abs.c");
        assert_eq!(path("C:\\src", "/abs.c"), "/abs.c");
        assert_eq!(path("build", "a.c"), "build\\a.c");
        assert_eq!(path("\\\\srv\\share", "sub/m.obj"), "\\\\srv\\share\\sub\\m.obj");
        assert_eq!(path("\\\\srv\\share", "../../../a.c"), "\\\\srv\\a.c");
        assert_eq!(path("//srv/share", "./m.c"), "//srv/share/m.c");
        assert_eq!(path("\\\\srv", ".."), "\\\\srv\\");
    }

    use super::{find_mangle, kill_at};

    #[test]
    fn find_mangle_takes_lld_links_spellings_in_order() {
        let defined: [&[u8]; 4] = [b"?f@@YAXXZ", b"f@@8", b"@f@8", b"_g@4"];
        let find = |name, i386, gnu| find_mangle(name, i386, gnu, defined);
        assert_eq!(find("_f", true, false), Some(b"@f@8".as_slice()));
        assert_eq!(find("_g", true, true), Some(b"_g@4".as_slice()));
        assert_eq!(find("f", false, false), Some(b"?f@@YAXXZ".as_slice()));
        assert_eq!(find("f", false, true), None);
        let vectorcall: [&[u8]; 2] = [b"?v@@YAXXZ", b"v@@16"];
        assert_eq!(find_mangle("_v", true, false, vectorcall), Some(b"v@@16".as_slice()));
        assert_eq!(find_mangle("_v", true, true, vectorcall), None);
    }

    #[test]
    fn kill_at_drops_stdcall_and_fastcall_decoration() {
        assert_eq!(kill_at("mul@8"), Some("mul"));
        assert_eq!(kill_at("@fm@8"), Some("fm"));
        assert_eq!(kill_at("vfa@@4"), Some("vfa"));
        assert_eq!(kill_at("add"), None);
        assert_eq!(kill_at("?f@@YAXXZ"), None);
        assert_eq!(kill_at("a@b"), None);
    }
}
