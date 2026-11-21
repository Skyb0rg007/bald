//! What a linker script declares beside its output section descriptions:
//! `MEMORY` regions, `PHDRS` segments, `INSERT`, and the addresses the
//! command line imposes on the layout.

use bald_script_expr::Expr;

/// A discarded section's input patterns and inherited program-header tags.
#[derive(Clone, Debug)]
pub struct Discard<T> {
    pub specs: Vec<T>,
    pub phdrs: Vec<bald_script_name::Name>,
}
impl<T> From<Vec<T>> for Discard<T> {
    fn from(specs: Vec<T>) -> Self {
        Self { specs, phdrs: Vec::new() }
    }
}
impl<T> std::ops::Deref for Discard<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Self::Target {
        &self.specs
    }
}
impl<T> std::ops::DerefMut for Discard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.specs
    }
}
impl<'a, T> IntoIterator for &'a Discard<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.specs.iter()
    }
}
impl<'a, T> IntoIterator for &'a mut Discard<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.specs.iter_mut()
    }
}

const MEMORY_READ_ONLY: u8 = 1 << 0;
const MEMORY_WRITABLE: u8 = 1 << 1;
const MEMORY_EXECUTABLE: u8 = 1 << 2;
const MEMORY_ALLOCATABLE: u8 = 1 << 3;
const MEMORY_INITIALIZED: u8 = 1 << 4;
const MEMORY_LLD_WRITABLE: u8 = 1 << 5;

/// A `MEMORY` region's `(rwxail)` filter for output sections that do not name
/// a region explicitly. Attributes before `!` are alternatives to accept;
/// attributes after it are alternatives to reject in GNU ld. LLD toggles the
/// inversion state and tests actual writable section flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryAttributes {
    accept: u8,
    reject: u8,
}

const _: [(); 2] = [(); std::mem::size_of::<MemoryAttributes>()];

impl MemoryAttributes {
    pub fn parse(text: &str) -> Result<Self, bald_error::Diagnostic> {
        Self::parse_for(text, false)
    }

    pub fn parse_for(text: &str, lld: bool) -> Result<Self, bald_error::Diagnostic> {
        let mut accept = 0u8;
        let mut reject = 0u8;
        let mut inverted = false;
        for ch in text.bytes() {
            // GNU rejection sticks after the first `!`; LLD toggles each time.
            if ch == b'!' {
                inverted = !lld || !inverted;
                continue;
            }
            let bit = match ch.to_ascii_lowercase() {
                b'r' => MEMORY_READ_ONLY,
                b'w' if lld => MEMORY_LLD_WRITABLE,
                b'w' => MEMORY_WRITABLE,
                b'x' => MEMORY_EXECUTABLE,
                b'a' => MEMORY_ALLOCATABLE,
                b'i' | b'l' if !lld => MEMORY_INITIALIZED,
                _ => {
                    return Err(format!(
                        "unknown MEMORY attribute `{}` (expected r, w, x, a, i, l or !)",
                        char::from(ch)
                    )
                    .into());
                }
            };
            if inverted {
                reject |= bit;
            } else {
                accept |= bit;
            }
        }
        if text.is_empty() || !lld && accept == 0 && reject == 0 {
            return Err("MEMORY attribute list is empty".into());
        }
        Ok(Self { accept, reject })
    }

    /// The attributes of both lists, as a redeclared region has.
    pub fn union(self, other: Self) -> Self {
        Self { accept: self.accept | other.accept, reject: self.reject | other.reject }
    }

    /// Does an output section with these properties satisfy the filter?
    pub(crate) fn matches(self, writable: bool, allocatable: bool, executable: bool, initialized: bool) -> bool {
        // `w` is BFD's SEC_DATA, which every non-code section with contents
        // has, `.rodata` included, and a writable `.bss` too: `r` is
        // SEC_READONLY, so a read-only data section answers to both.
        let mut attributes = if writable { MEMORY_LLD_WRITABLE } else { MEMORY_READ_ONLY };
        if !executable && (writable || initialized) {
            attributes |= MEMORY_WRITABLE;
        }
        if allocatable {
            attributes |= MEMORY_ALLOCATABLE;
        }
        if executable {
            attributes |= MEMORY_EXECUTABLE;
        }
        if initialized {
            attributes |= MEMORY_INITIALIZED;
        }
        attributes & self.accept != 0 && attributes & self.reject == 0
    }
}

impl std::fmt::Display for MemoryAttributes {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (mask, invert) in [(self.accept, false), (self.reject, true)] {
            if mask == 0 {
                continue;
            }
            if invert {
                out.write_str("!")?;
            }
            for (bit, name) in [
                (MEMORY_EXECUTABLE, "x"),
                (MEMORY_READ_ONLY, "r"),
                (MEMORY_WRITABLE | MEMORY_LLD_WRITABLE, "w"),
                (MEMORY_ALLOCATABLE, "a"),
                (MEMORY_INITIALIZED, "i"),
            ] {
                if mask & bit != 0 {
                    out.write_str(name)?;
                }
            }
        }
        Ok(())
    }
}

/// One `MEMORY` region: a named address range output sections are
/// allocated from, and whose exhaustion is an error rather than a silent
/// overlap.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryRegion {
    /// Number of section commands preceding this declaration (DEFINED visibility).
    pub command_index: usize,
    pub name: bald_script_name::Name,
    pub attributes: Option<MemoryAttributes>,
    pub origin: Expr,
    pub length: Expr,
}

impl MemoryRegion {
    /// BFD lazily creates undeclared regions when a consumer first reads them.
    pub fn implicit(name: bald_script_name::Name) -> Self {
        Self { command_index: 0, name, attributes: None, origin: Expr::Num(0), length: Expr::Num(u64::MAX) }
    }
}

/// Per-link warnings produced lazily by expression evaluation. Empty links
/// keep the cell uninitialized; parsed-script clones start a fresh observation.
#[derive(Debug, Default)]
pub struct LazyWarnings(std::sync::OnceLock<Box<std::sync::Mutex<WarningState>>>);
#[derive(Debug, Default)]
struct WarningState {
    messages: Vec<String>,
    memory: Vec<(u8, Box<[u8]>)>,
}
impl Clone for LazyWarnings {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl LazyWarnings {
    fn state(&self) -> &std::sync::Mutex<WarningState> {
        self.0.get_or_init(|| Box::new(std::sync::Mutex::new(WarningState::default())))
    }
    pub fn push(&self, text: String) {
        self.state().lock().unwrap_or_else(std::sync::PoisonError::into_inner).messages.push(text);
    }
    pub fn push_once(&self, text: String) {
        let mut state = self.state().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.messages.contains(&text) {
            state.messages.push(text);
        }
    }
    /// Deduplicate a named warning before allocating or formatting its text.
    pub fn push_once_parts(&self, prefix: &str, name: &[u8], suffix: &str) {
        let name = String::from_utf8_lossy(name);
        let mut state = self.state().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.messages.iter().any(|message| {
            message.strip_prefix(prefix).and_then(|text| text.strip_suffix(suffix)) == Some(name.as_ref())
        }) {
            state.messages.push([prefix, &name, suffix].concat());
        }
    }
    fn claim_memory(&self, name: &[u8], kind: u8) -> bool {
        let mut state = self.state().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.memory.iter().any(|(k, n)| *k == kind && &**n == name) {
            return false;
        }
        state.memory.push((kind, name.into()));
        true
    }
    /// Reserve the canonical raw identity for a PHDR caller's warning vector.
    pub fn claim_missing_region(&self, name: &[u8]) -> bool {
        self.claim_memory(name, 0)
    }
    /// Whether an expression read the `ORIGIN`/`LENGTH` of an undeclared
    /// region: GNU ld then adds the region, as if declared.
    pub fn read_undeclared_region(&self) -> bool {
        self.0.get().is_some_and(|state| {
            state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).memory.iter().any(|(kind, _)| *kind == 0)
        })
    }
    pub fn missing_region(&self, name: &[u8]) {
        if self.claim_missing_region(name) {
            self.push(format!("memory region `{}` not declared", String::from_utf8_lossy(name)));
        }
    }
    pub fn invalid_memory_field(&self, name: &[u8], origin: bool) {
        if self.claim_memory(name, if origin { 1 } else { 2 }) {
            self.push(format!(
                "invalid {} for memory region {}",
                if origin { "origin" } else { "length" },
                String::from_utf8_lossy(name)
            ));
        }
    }
    pub fn take(&self) -> Vec<String> {
        self.0.get().map_or_else(Vec::new, |messages| {
            let mut state = messages.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.memory.clear();
            std::mem::take(&mut state.messages)
        })
    }
}

/// GNU's missing-region value. Only evaluated lookups issue this warning.
#[cold]
#[inline(never)]
pub fn undeclared_region(name: &[u8], lld: bool, warnings: &LazyWarnings) -> Option<(u64, u64)> {
    if lld {
        return None;
    }
    warnings.missing_region(name);
    Some((0, u64::MAX))
}

/// `INSERT AFTER .data;` — the SECTIONS block adds to the built-in layout
/// instead of replacing it.
#[derive(Debug, Clone)]
pub struct Insert {
    /// After the named section, rather than before it.
    pub after: bool,
    /// Empty for after the layout's last allocated section: where GNU ld's
    /// default script, to which it appends an input script's SECTIONS,
    /// leaves them.
    pub section: bald_script_name::Name,
    /// Start and end of the commands moved, before applying any INSERT.
    pub start: usize,
    pub end: usize,
}

/// One `PHDRS` declaration: a program header the image will carry, named so
/// output sections can be assigned to it.
#[derive(Debug, Clone)]
pub struct PhdrDecl {
    pub name: bald_script_name::Name,
    pub p_type: u32,
    /// `FILEHDR` / `PHDRS`: the segment covers the ELF header and the
    /// program header table, which is how a PT_LOAD comes to start at the
    /// beginning of the file.
    pub filehdr: bool,
    pub phdrs: bool,
    /// `FLAGS(n)`: explicit p_flags, rather than the permissions of the
    /// sections that land in it.
    pub flags: Option<Expr>,
    /// `AT(expr)`: the segment's load address.
    pub at: Option<Expr>,
}

/// The first PT_LOAD declared with `FILEHDR` or `PHDRS` after a PT_LOAD
/// without either, which GNU ld refuses ("PHDRS and FILEHDR are not
/// supported when prior PT_LOAD headers lack them"); ld.lld lays it out.
pub fn late_header_load(phdrs: &[PhdrDecl]) -> Option<&PhdrDecl> {
    const PT_LOAD: u32 = 1;
    let mut bare = false;
    phdrs.iter().filter(|d| d.p_type == PT_LOAD).find(|d| {
        let headers = d.filehdr || d.phdrs;
        let late = headers && bare;
        bare |= !headers;
        late
    })
}

/// Addresses the command line imposes on a script's layout: `-Ttext=`,
/// `-Tdata=`, `-Tbss=` and `--section-start` place an output section, as
/// ld's address statements do, and `-Ttext-segment=` and the others name
/// what `SEGMENT_START("text-segment", ...)` reads.
#[derive(Debug, Default, Clone)]
pub struct AddressOverrides {
    pub sections: Vec<(String, u64)>,
    pub segments: Vec<(String, u64)>,
}

impl AddressOverrides {
    /// The address the command line gives this output section.
    pub fn section(&self, name: &[u8]) -> Option<u64> {
        (self.sections.iter().rev()).find(|(n, _)| n.as_bytes() == name).map(|&(_, address)| address)
    }

    /// The value `SEGMENT_START(name, ...)` takes from the command line.
    pub fn segment(&self, name: &str) -> Option<u64> {
        (self.segments.iter().rev()).find(|(n, _)| n == name).map(|&(_, address)| address)
    }
}

/// The allocated output sections GNU ld's default ELF scripts name, across
/// its targets.
pub fn default_script_section(name: &[u8]) -> bool {
    matches!(
        name,
        b".note.gnu.build-id"
            | b".note.build-id"
            | b".note.ABI-tag"
            | b".note.gnu.property"
            | b".note.gnu-property"
            | b".note.package"
            | b".note.dlopen"
            | b".note.netbsd.ident"
            | b".note.openbsd.ident"
    ) || name.starts_with(b".rela.")
        || name.starts_with(b".rel.")
        || name.starts_with(b".gnu.version")
        || matches!(
            name,
            b".interp"
                | b".hash"
                | b".gnu.hash"
                | b".dynsym"
                | b".dynstr"
                | b".relr.dyn"
                | b".relr.auth.dyn"
                | b".init"
                | b".plt"
                | b".plt.got"
                | b".plt.sec"
                | b".iplt"
                | b".text"
                | b".fini"
                | b".rodata"
                | b".rodata1"
                | b".srodata"
                | b".sdata2"
                | b".sbss2"
                | b".eh_frame_hdr"
                | b".eh_frame"
                | b".sframe"
                | b".gcc_except_table"
                | b".gnu_extab"
                | b".exception_ranges"
                | b".ARM.extab"
                | b".ARM.exidx"
                | b".tdata"
                | b".tbss"
                | b".preinit_array"
                | b".init_array"
                | b".fini_array"
                | b".ctors"
                | b".dtors"
                | b".jcr"
                | b".data.rel.ro"
                | b".dynamic"
                | b".got"
                | b".got.plt"
                | b".got2"
                | b".toc"
                | b".opd"
                | b".branch_lt"
                | b".glink"
                | b".data"
                | b".data1"
                | b".sdata"
                | b".sbss"
                | b".bss"
                | b".lrodata"
                | b".ldata"
                | b".lbss"
                | b".tm_clone_table"
        )
}

/// The first MEMORY attribute filter accepting this output's properties.
pub fn implicit_region(
    regions: &[MemoryRegion],
    (writable, allocatable, executable, initialized): (bool, bool, bool, bool),
) -> Option<&[u8]> {
    regions.iter().find_map(|region| {
        region
            .attributes
            .filter(|attributes| attributes.matches(writable, allocatable, executable, initialized))
            .map(|_| region.name.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::{LazyWarnings, MemoryAttributes, undeclared_region};

    #[test]
    fn lazy_warnings_keep_empty_links_unallocated_and_track_only_evaluated_defaults() {
        let warnings = LazyWarnings::default();
        assert!(warnings.take().is_empty());
        assert!(warnings.0.get().is_none());
        assert_eq!(undeclared_region(b"absent", true, &warnings), None);
        assert!(warnings.0.get().is_none());
        assert_eq!(undeclared_region(b"absent", false, &warnings), Some((0, u64::MAX)));
        assert_eq!(warnings.take(), ["memory region `absent` not declared"]);
        assert!(warnings.take().is_empty());
    }

    #[test]
    fn named_warnings_deduplicate_across_apis_and_lossy_names() {
        let warnings = LazyWarnings::default();
        assert!(warnings.0.get().is_none());
        warnings.push_once_parts("before `", b".data", "'");
        warnings.push_once("before `.data'".into());
        warnings.push_once_parts("before `", b".data", "'");
        warnings.push_once_parts("before `", b".\xff", "'");
        warnings.push_once_parts("before `", b".\xfe", "'");
        assert_eq!(warnings.take(), ["before `.data'", "before `.�'"]);
        warnings.push_once_parts("before `", b".data", "'");
        assert_eq!(warnings.take(), ["before `.data'"]);
    }

    /// `(w)` is BFD's SEC_DATA and `(r)` its SEC_READONLY, as GNU ld assigns
    /// default regions: `.rodata` answers to both, code and a read-only
    /// NOBITS section to neither of `w`.
    #[test]
    fn attributes_read_as_bfd_section_flags() {
        let parse = |text| MemoryAttributes::parse(text).unwrap();
        // (writable, allocatable, executable, initialized)
        let text = (false, true, true, true);
        let rodata = (false, true, false, true);
        let data = (true, true, false, true);
        let bss = (true, true, false, false);
        let read_only_nobits = (false, true, false, false);
        let writable_code = (true, true, true, true);
        let matches = |attributes: MemoryAttributes, (w, a, x, i)| attributes.matches(w, a, x, i);
        for (section, w) in [
            (text, false),
            (rodata, true),
            (data, true),
            (bss, true),
            (read_only_nobits, false),
            (writable_code, false),
        ] {
            assert_eq!(matches(parse("w"), section), w);
        }
        assert!(matches(parse("r"), rodata) && !matches(parse("r!w"), rodata));
        assert!(matches(parse("rx"), text) && !matches(parse("r"), bss));
        // A second `!` leaves the rest rejected, as in GNU ld.
        assert!(!matches(parse("r!w!x"), text) && matches(parse("r!w!x"), read_only_nobits));
    }
}
