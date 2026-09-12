//! PE32+ executable and DLL writer for AMD64 and ARM64 COFF inputs.
//!
//! It resolves symbols and archives, deduplicates COMDATs, applies COFF
//! relocations, and emits imports, exports, SEH metadata, TLS, base
//! relocations, CodeView/PDB debugging information, and MinGW-compatible
//! import-library side outputs.

mod export_filter;
pub use export_filter::AutoExportFilter;
pub mod names;

use bald_pe_import as import;
use bald_pe_write_types::{ExportSymbol, InputSectionId, InputSectionRef, OutputSectionId};

use anyhow::{Context, Result, bail};
use bald_coff::{
    CoffObject, IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_ASSOCIATIVE,
    IMAGE_COMDAT_SELECT_EXACT_MATCH, IMAGE_COMDAT_SELECT_LARGEST, IMAGE_COMDAT_SELECT_NODUPLICATES,
    IMAGE_COMDAT_SELECT_SAME_SIZE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
};
use bald_coff_archive::{IMPORT_NAME_ORDINAL, IMPORT_TYPE_CODE, ShortImport};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub const SUBSYSTEM_CONSOLE: u16 = 3;
pub const SUBSYSTEM_GUI: u16 = 2;

pub const DEFAULT_FILE_ALIGN: u32 = 0x200;
pub const DEFAULT_SECT_ALIGN: u32 = 0x1000;

// Base-relocation entry types (.reloc).
pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;
/// Empty local-symbol slot; validated PE image RVAs are at most `u32::MAX`.
pub const NO_RVA: u64 = u64::MAX;

pub fn validate_options<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: ValidationOptions,
) -> Result<(u64, u64, bool, u64)> {
    let total_sections = objects.iter().try_fold(0usize, |total, object| {
        u32::try_from(object.sections.len()).context("PE object section count exceeds u32")?;
        total
            .checked_add(object.sections.len())
            .context("aggregate PE section count overflows usize")
    })?;
    validate_id_capacities(objects.len(), total_sections)?;
    if !matches!(
        opts.machine,
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64
    ) {
        return Err(bald_error::unsupported(format!(
            "unsupported PE machine {:#06x}",
            opts.machine
        )));
    }
    for object in objects {
        if object.header.machine != 0 && object.header.machine != opts.machine {
            bail!(
                "{}: COFF machine {:#06x} does not match output machine {:#06x}",
                object.name,
                object.header.machine,
                opts.machine
            );
        }
    }
    for import in imports {
        if import.machine != opts.machine {
            bail!(
                "import `{}` from {} has COFF machine {:#06x}, but the output machine is {:#06x}",
                import.name,
                import.dll,
                import.machine,
                opts.machine
            );
        }
    }
    bald_coff::validate_fail_if_mismatch(objects)?;
    let file_align = opts.file_alignment as u64;
    let sect_align = opts.section_alignment as u64;
    if !(0x200..=0x1_0000).contains(&opts.file_alignment) || !opts.file_alignment.is_power_of_two()
    {
        bail!("PE file alignment must be a power of two from 512 through 65536");
    }
    if !opts.section_alignment.is_power_of_two()
        || opts.section_alignment < opts.file_alignment
        || (opts.section_alignment < 0x1000 && opts.section_alignment != opts.file_alignment)
    {
        bail!(
            "PE section alignment must be a power of two at least as large as file alignment; below 4096 they must be equal"
        );
    }
    if opts.stack_commit > opts.stack_reserve {
        bail!("PE stack commit size exceeds its reserve size");
    }
    if opts.heap_commit > opts.heap_reserve {
        bail!("PE heap commit size exceeds its reserve size");
    }
    let arm64 = opts.machine == IMAGE_FILE_MACHINE_ARM64;
    let thunk_size = if arm64 { 12 } else { 6 };
    Ok((file_align, sect_align, arm64, thunk_size))
}

fn validate_id_capacities(objects: usize, input_sections: usize) -> Result<()> {
    u32::try_from(objects).context("PE object count exceeds u32")?;
    // Preparation can add at most the ctor/dtor/common sections plus five
    // import/export/debug/thunk sections. Reserve all eight up front so every
    // subsequent ID construction is a branch-free cast.
    let output_section_bound = input_sections
        .checked_add(8)
        .context("PE output-section bound overflows usize")?;
    u32::try_from(output_section_bound).context("PE output-section count exceeds u32")?;
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use bald_pe_write_types::OutputSectionId;

    use super::{Def, validate_id_capacities};

    #[test]
    fn compact_id_bounds_are_fallible() {
        validate_id_capacities(10, 20).unwrap();
        let overflow = u32::MAX as usize + 1;
        assert!(validate_id_capacities(overflow, 0).is_err());
        assert!(validate_id_capacities(0, overflow).is_err());
    }

    #[test]
    fn definition_sources_distinguish_inputs_from_synthetics() {
        let out = OutputSectionId::from_u32(2);
        let input = Def::from_input(10, out, 3, 4);
        assert!(input.is_source(3, 4));
        assert!(!input.is_source(3, 5));
        assert_eq!(input.source_object(), Some(3));

        let synthetic = Def::synthetic(10, out);
        assert!(!synthetic.is_source(3, 4));
        assert_eq!(synthetic.source_object(), None);
    }
}

#[derive(Clone, Copy)]
pub struct ValidationOptions {
    pub machine: u16,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IcfMode {
    #[default]
    None,
    Safe,
    All,
}

impl IcfMode {
    pub fn enabled(self) -> bool {
        self != Self::None
    }
}

pub struct PeOptions {
    pub auto_import: bool,
    pub runtime_pseudo_reloc: bool,
    pub auto_import_symbols: Vec<String>,
    pub incremental: bool,
    pub incremental_record: bool,
    /// Real file inputs eligible for changed-object patches; archive members have no such path.
    pub incremental_inputs: Option<FxHashSet<String>>,
    pub cet_compat: bool,
    pub fixed: bool,
    pub dynamic_base: bool,
    pub nx_compat: bool,
    pub call_graph_profile_sort: bool,
    pub call_graph_order: Vec<bald_call_graph_types::NamedCallGraphEdge>,
    pub guard_cf: bool,
    pub guard_longjmp: bool,
    pub guard_ehcont: bool,
    pub delay_load: Vec<String>,
    pub timestamp: u32,
    pub pdb_page_size: Option<u32>,
    pub pdb_source_path: Option<String>,
    pub natvis: Vec<(String, Vec<u8>)>,
    /// Discard unreferenced COMDAT sections after duplicate selection.
    pub gc_sections: bool,
    /// Fold identical code and compatible COMDAT metadata.
    pub icf: IcfMode,
    pub image_base: u64,
    pub subsystem: u16,
    pub entry: String,
    pub machine: u16,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    /// UTF-8 path stored in the CodeView RSDS record. `None` omits the PE
    /// debug directory entirely.
    pub pdb_path: Option<String>,
    /// Image output directory used to locate compiler type-server PDBs.
    pub type_server_dir: Option<std::path::PathBuf>,
    pub export_all_symbols: bool,
    pub excluded_symbols: Vec<String>,
    pub excluded_libraries: Vec<String>,
    /// Explicit `/EXPORT:` specifications supplied by the command line.
    pub exports: Vec<String>,
    pub large_address_aware: bool,
    pub allow_multiple_definition: bool,
    /// Build a DLL (`-shared` / `/dll`): IMAGE_FILE_DLL, an export table, and
    /// an optional (possibly empty) entry point.
    pub dll: bool,
    pub dll_name: String,
}

impl Default for PeOptions {
    fn default() -> Self {
        PeOptions {
            auto_import: false,
            runtime_pseudo_reloc: true,
            auto_import_symbols: Vec::new(),
            incremental: false,
            incremental_record: false,
            incremental_inputs: None,
            cet_compat: false,
            fixed: false,
            dynamic_base: true,
            nx_compat: true,
            call_graph_profile_sort: true,
            call_graph_order: Vec::new(),
            guard_cf: false,
            guard_longjmp: false,
            guard_ehcont: false,
            delay_load: Vec::new(),
            timestamp: 0,
            pdb_page_size: None,
            pdb_source_path: None,
            natvis: Vec::new(),
            gc_sections: false,
            icf: IcfMode::None,
            image_base: 0x1_4000_0000,
            subsystem: SUBSYSTEM_CONSOLE,
            entry: "mainCRTStartup".into(),
            machine: IMAGE_FILE_MACHINE_AMD64,
            file_alignment: DEFAULT_FILE_ALIGN,
            section_alignment: DEFAULT_SECT_ALIGN,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            image_version: (0, 0),
            subsystem_version: (6, 0),
            pdb_path: None,
            type_server_dir: None,
            export_all_symbols: false,
            excluded_symbols: Vec::new(),
            excluded_libraries: Vec::new(),
            exports: Vec::new(),
            large_address_aware: true,
            allow_multiple_definition: false,
            dll: false,
            dll_name: "a.dll".into(),
        }
    }
}

/// Deterministic identity shared by the PE CodeView record and PDB stream 1.
pub fn codeview_guid(objects: &[CoffObject], imports: &[ShortImport]) -> [u8; 16] {
    // Objects dominate the work and are independent. Hashing each one's
    // semantic content separately lets the linker use its worker pool without
    // making the final identity depend on scheduling: `collect` retains input
    // order and the small reduction below remains serial. This deliberately
    // excludes the COFF timestamp, preserving reproducible-build behavior.
    let object_digests: Vec<[u8; 16]> = objects.par_iter().map(coff_content_digest).collect();

    let mut hash = GuidHash::new();
    for digest in &object_digests {
        hash.mix(digest);
    }
    for import in imports {
        hash.mix(&import.machine.to_le_bytes());
        hash.mix(import.dll.as_bytes());
        hash.mix(import.name.as_bytes());
        hash.mix(import.import_name.as_bytes());
        hash.mix(&import.import_type.to_le_bytes());
        hash.mix(&import.name_type.to_le_bytes());
        hash.mix(&import.ordinal_or_hint.to_le_bytes());
    }
    hash.finish()
}

pub fn coff_content_digest(object: &CoffObject<'_>) -> [u8; 16] {
    if bald_coff::is_bigobj(object.data) {
        let header_identity = u64::from_le_bytes(object.data[..8].try_into().unwrap());
        return twox_hash::XxHash3_128::oneshot_with_seed(header_identity, &object.data[12..])
            .to_le_bytes();
    }
    // Parsing has already established that every COFF object has a complete
    // 20-byte file header. Hash its validated representation directly instead
    // of revisiting every parsed section and symbol. Besides avoiding many
    // tiny hash calls, this covers relocation records and section attributes
    // that also affect the linked image. TimeDateStamp occupies bytes 4..8 and
    // is the one intentionally excluded input to a reproducible debug ID.
    let header_identity = u32::from_le_bytes(
        object.data[..4]
            .try_into()
            .expect("a parsed COFF object has a complete file header"),
    ) as u64;
    twox_hash::XxHash3_128::oneshot_with_seed(header_identity, &object.data[8..]).to_le_bytes()
}

pub struct GuidHash {
    a: u64,
    b: u64,
}

impl Default for GuidHash {
    fn default() -> Self {
        Self::new()
    }
}

impl GuidHash {
    pub fn new() -> Self {
        Self {
            a: 0xcbf2_9ce4_8422_2325,
            b: 0x8422_2325_cbf2_9ce4,
        }
    }

    pub fn mix(&mut self, bytes: &[u8]) {
        const A_PRIME: u64 = 0x9e37_79b1_85eb_ca87;
        const B_PRIME: u64 = 0xc2b2_ae3d_27d4_eb4f;
        let Self { a, b } = self;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_le_bytes(chunk.try_into().expect("an exact chunk is eight bytes"));
            *a = (*a ^ word).rotate_left(27).wrapping_mul(A_PRIME);
            *b = (*b ^ word.swap_bytes())
                .rotate_left(31)
                .wrapping_mul(B_PRIME);
        }
        let mut tail = 0u64;
        for (shift, &byte) in chunks.remainder().iter().enumerate() {
            tail |= (byte as u64) << (shift * 8);
        }
        let len = bytes.len() as u64;
        *a = (*a ^ tail ^ len.rotate_left(17)).wrapping_mul(A_PRIME);
        *b = (*b ^ tail.swap_bytes() ^ len.rotate_left(41)).wrapping_mul(B_PRIME);
    }

    pub fn finish(self) -> [u8; 16] {
        let mut guid = [0u8; 16];
        guid[..8].copy_from_slice(&avalanche(self.a).to_le_bytes());
        guid[8..].copy_from_slice(&avalanche(self.b).to_le_bytes());
        guid
    }
}

fn avalanche(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod guid_hash_tests {
    use bald_coff::{CoffObject, IMAGE_FILE_MACHINE_AMD64};

    use super::{GuidHash, coff_content_digest};

    fn digest(parts: &[&[u8]]) -> [u8; 16] {
        let mut hash = GuidHash::new();
        for part in parts {
            hash.mix(part);
        }
        hash.finish()
    }

    #[test]
    fn debug_identity_distinguishes_content_and_field_boundaries() {
        assert_ne!(digest(&[b"abc"]), digest(&[b"abd"]));
        assert_ne!(digest(&[b"ab", b"c"]), digest(&[b"a", b"bc"]));
    }

    #[test]
    fn bigobj_identity_ignores_its_timestamp_without_ignoring_header_fields() {
        let mut bytes = vec![0; 56];
        bytes[..8].copy_from_slice(&[0, 0, 255, 255, 2, 0, 0x64, 0x86]);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        let initial = coff_content_digest(&CoffObject::parse("big", &bytes).unwrap());
        bytes[8..12].copy_from_slice(&123u32.to_le_bytes());
        assert_eq!(
            initial,
            coff_content_digest(&CoffObject::parse("big", &bytes).unwrap())
        );
        bytes[6..8].copy_from_slice(&bald_coff::IMAGE_FILE_MACHINE_ARM64.to_le_bytes());
        assert_ne!(
            initial,
            coff_content_digest(&CoffObject::parse("big", &bytes).unwrap())
        );
    }

    #[test]
    fn coff_identity_ignores_only_the_timestamp() {
        fn object(timestamp: u32, characteristics: u16) -> Vec<u8> {
            let mut bytes = vec![0; 20];
            bytes[..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
            bytes[4..8].copy_from_slice(&timestamp.to_le_bytes());
            bytes[18..20].copy_from_slice(&characteristics.to_le_bytes());
            bytes
        }

        let first_bytes = object(1, 0);
        let timestamp_bytes = object(2, 0);
        let content_bytes = object(1, 1);
        let first = CoffObject::parse("first.obj", &first_bytes).unwrap();
        let timestamp = CoffObject::parse("timestamp.obj", &timestamp_bytes).unwrap();
        let content = CoffObject::parse("content.obj", &content_bytes).unwrap();

        assert_eq!(coff_content_digest(&first), coff_content_digest(&timestamp));
        assert_ne!(coff_content_digest(&first), coff_content_digest(&content));
    }
}

pub struct ExportRequest {
    /// Name visible to consumers in the DLL export table.
    pub name: String,
    /// Local COFF definition, or the `DLL.symbol` destination of a forwarder.
    pub target: String,
    /// `name=DLL.symbol` is a PE forwarder rather than a local symbol alias.
    pub forwarder: bool,
    pub ordinal: Option<u16>,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

/// Export request after the ordinal-assignment phase. Downstream PE writers
/// consume this type, so an export without an ordinal cannot reach them.
pub struct AssignedExport {
    pub name: String,
    pub target: String,
    pub forwarder: bool,
    pub ordinal: u16,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

/// Parse the common grammar used by command-line and `.drectve` `/EXPORT:`
/// requests. Options after a comma (`DATA`, `NONAME`, `PRIVATE`, or an
/// ordinal) do not change which COFF definition supplies an alias's RVA.
pub fn parse_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    let spec_end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..spec_end];
    let (name, target, aliased) = match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => (&spec[..equal], &spec[equal + 1..], true),
        None => (spec, spec, false),
    };
    if name.is_empty() || target.is_empty() {
        bail!("{source}: /EXPORT directive has an empty public or target name");
    }
    // link.exe and LLD interpret an aliased target containing a dot as a
    // forwarder even if a COFF definition happens to have that spelling. The
    // final component is a symbol or `#ordinal`; the preceding portion names
    // the destination module.
    let forwarder = aliased && target.contains(&b'.');
    if forwarder {
        let dot = target.iter().rposition(|&byte| byte == b'.').unwrap();
        if dot == 0 || dot + 1 == target.len() {
            bail!("{source}: /EXPORT forwarder has an empty module or symbol");
        }
    }
    let mut ordinal = None;
    let mut noname = false;
    let mut data = false;
    let mut private = false;
    if spec_end < value.len() {
        for option in value[spec_end + 1..].split(|&byte| byte == b',') {
            if option.eq_ignore_ascii_case(b"noname") {
                noname = true;
            } else if option.eq_ignore_ascii_case(b"data") {
                data = true;
            } else if option.eq_ignore_ascii_case(b"private") {
                private = true;
            } else if let Some(number) = option.strip_prefix(b"@") {
                let text = std::str::from_utf8(number)
                    .with_context(|| format!("{source}: /EXPORT ordinal is not ASCII"))?;
                let parsed = text
                    .parse::<u16>()
                    .with_context(|| format!("{source}: invalid /EXPORT ordinal `{text}`"))?;
                if parsed == 0 {
                    bail!("{source}: /EXPORT ordinal must be from 1 through 65535");
                }
                if ordinal.replace(parsed).is_some() {
                    bail!("{source}: /EXPORT directive specifies multiple ordinals");
                }
            } else if !option.is_empty() {
                return Err(bald_error::unsupported(format!(
                    "{source}: unsupported /EXPORT option `{}`",
                    String::from_utf8_lossy(option)
                )));
            }
        }
    }
    if noname && ordinal.is_none() {
        bail!("{source}: a NONAME export requires an explicit ordinal");
    }
    Ok(ExportRequest {
        name: String::from_utf8_lossy(name).into_owned(),
        target: String::from_utf8_lossy(target).into_owned(),
        forwarder,
        ordinal,
        noname,
        data,
        private,
    })
}

pub fn collect_exports(objects: &[CoffObject], explicit: &[String]) -> Result<Vec<ExportRequest>> {
    let mut out = Vec::new();
    for object in objects {
        for value in object.directive_values(b"export") {
            out.push(parse_export(value, &object.name)?);
        }
    }
    for value in explicit {
        out.push(parse_export(value.as_bytes(), "command line")?);
    }
    Ok(out)
}

/// Symbols named by `/INCLUDE:` directives. They are link roots even without
/// relocations and must remain diagnosed if no object or import defines them.
pub fn collect_forced_symbols<'a>(objects: &'a [CoffObject<'a>]) -> Result<Vec<&'a [u8]>> {
    let mut out = Vec::new();
    let mut seen: FxHashSet<&[u8]> = FxHashSet::default();
    for object in objects {
        for name in object.directive_values(b"include") {
            if name.is_empty() {
                bail!("{}: /INCLUDE directive has an empty symbol", object.name);
            }
            if seen.insert(name) {
                out.push(name);
            }
        }
    }
    Ok(out)
}

pub struct ImportSelection<'a> {
    pub alternate_names: &'a FxHashMap<&'a [u8], &'a [u8]>,
    pub defined: &'a names::NameMap<'a, ()>,
    pub coff_weak: &'a FxHashMap<&'a [u8], &'a [u8]>,
    pub available: &'a FxHashMap<&'a str, &'a ShortImport>,
    pub needed: &'a mut Vec<import::Needed>,
    pub needed_seen: &'a mut FxHashSet<String>,
    pub thunk_symbols: &'a mut Vec<String>,
    pub thunk_seen: &'a mut FxHashSet<String>,
}

pub fn select_import(name: &[u8], selection: &mut ImportSelection<'_>) -> bool {
    let mut current = name;
    for _ in 0..=selection.alternate_names.len() + selection.coff_weak.len() {
        // A real definition or a COFF auxiliary weak alias wins over a
        // `/ALTERNATENAME` directive at every point in an alias chain.
        if selection.defined.contains_key(current) {
            return false;
        }
        if let Some(&next) = selection.coff_weak.get(current) {
            current = next;
            continue;
        }
        let Ok(symbol) = std::str::from_utf8(current) else {
            return false;
        };
        let base = symbol.strip_prefix("__imp_").unwrap_or(symbol);
        if let Some(import) = selection.available.get(base) {
            if selection.needed_seen.insert(base.to_string()) {
                selection.needed.push(import::Needed {
                    dll: import.dll.clone(),
                    symbol: base.to_string(),
                    name: import.import_name.clone(),
                    hint: import.ordinal_or_hint,
                    by_ordinal: import.name_type == IMPORT_NAME_ORDINAL,
                });
            }
            // A bare code reference (no __imp_ prefix) needs a thunk. A forced
            // data import has no relocation to resolve, but still keeps its
            // IAT entry and import descriptor live.
            if symbol == base
                && import.import_type == IMPORT_TYPE_CODE
                && selection.thunk_seen.insert(base.to_string())
            {
                selection.thunk_symbols.push(base.to_string());
            }
            return true;
        }
        let Some(&next) = selection.alternate_names.get(current) else {
            return false;
        };
        current = next;
    }
    // A cycle has no defined destination and remains unresolved.
    false
}

/// Canonical output-section name: everything before a COFF grouping `$`
/// (`.text$mn` → `.text`), so grouped contributions coalesce.
pub fn canonical(name: &[u8]) -> &[u8] {
    match name.iter().position(|&c| c == b'$') {
        Some(i) => &name[..i],
        None => name,
    }
}

/// Should this input section be dropped rather than laid out? Link-info /
/// removable / debug metadata that the loader never sees.
pub fn is_droppable(o: &CoffObject, section: usize) -> bool {
    o.is_droppable_section(section)
}

/// An output section accumulating input contributions.
pub struct OutSec {
    pub name: Vec<u8>,
    pub chars: u32,
    pub align: u64,
    pub size: u64,     // virtual size (bytes actually used)
    pub rva: u64,      // assigned below
    pub file_off: u64, // assigned below (0 for .bss)
    pub has_raw: bool, // any initialized data?
}

pub struct DebugPlan {
    pub directory_size: u32,
    pub cet_off: Option<u64>,
    pub timestamp: u32,
    pub out: OutputSectionId,
    pub directory_off: u64,
    pub record_off: u64,
    pub record_size: u32,
    pub guid: [u8; 16],
    /// The CodeView path validated while the debug section was planned.
    pub pdb_path: String,
}

/// Import metadata contributed by a traditional GNU/MinGW import library.
/// Those archives contain ordinary COFF `.idata$2`/`$4`/`$5`/`$6`/`$7`
/// sections instead of Microsoft's compact short-import records.
#[derive(Clone, Copy)]
pub struct TraditionalImportPlan {
    pub out: OutputSectionId,
    pub dir_off: u64,
    pub dir_size: u64,
    pub iat_off: u64,
    pub iat_size: u64,
}

pub struct LinkOutput {
    pub incremental: Option<Vec<u8>>,
    pub image: Vec<u8>,
    pub pdb: Option<Vec<u8>>,
    pub exports: Vec<ExportSymbol>,
}

/// Where an input section landed: (out-section index, offset within it).
#[derive(Clone, Copy, Default)]
pub struct Placement {
    pub out: OutputSectionId,
    pub off: u64,
    pub dropped: bool,
    /// Symbols stay live, but the representative owns the bytes and relocations.
    pub folded: bool,
}

#[derive(Clone, Copy)]
pub struct Def {
    pub rva: u64,
    // A defined symbol's containing output section, for SECREL.
    pub out: OutputSectionId,
    source: u64,
}

impl Def {
    const NO_SOURCE: u64 = u64::MAX;

    pub fn from_input(rva: u64, out: OutputSectionId, object: usize, symbol: usize) -> Self {
        debug_assert!(object < u32::MAX as usize && symbol < u32::MAX as usize);
        Self {
            rva,
            out,
            source: ((object as u64) << 32) | symbol as u64,
        }
    }

    pub fn synthetic(rva: u64, out: OutputSectionId) -> Self {
        Self {
            rva,
            out,
            source: Self::NO_SOURCE,
        }
    }

    pub fn is_source(self, object: usize, symbol: usize) -> bool {
        self.source == (((object as u64) << 32) | symbol as u64)
    }

    pub fn source_object(self) -> Option<usize> {
        (self.source != Self::NO_SOURCE).then_some((self.source >> 32) as usize)
    }
}

/// A relocation target may be a section-backed definition or an absolute /
/// synthesized address. Section-relative relocations require the former.
#[derive(Clone, Copy)]
pub struct RelocTarget {
    pub absolute: bool,
    pub rva: u64,
    pub out: Option<OutputSectionId>,
}

/// A COMDAT section's role: a selectable leader keyed by its leader symbol, or
/// a section associated with another (kept iff the parent is kept).
#[derive(Clone, Copy)]
pub enum Comdat<'a> {
    Leader {
        key: &'a [u8],
        selection: u8,
    },
    Associative {
        parent: InputSectionId,
    },
    /// LLVM private-linkage data: a COMDAT with a local (rather than external)
    /// leader. Its identity is object-local, so it is always independently kept.
    Unique,
}

/// Classify each of an object's sections that participates in a COMDAT. The
/// section-definition symbol (a static symbol with an aux record) carries the
/// selection; the COMDAT's identity is the *next* symbol — its leader (e.g.
/// the inline function or vtable). Associative sections point at their parent
/// section via the aux `Number` field.
pub fn comdat_info<'a>(o: &'a CoffObject) -> Result<Vec<Option<Comdat<'a>>>> {
    let mut info: Vec<Option<Comdat<'a>>> = (0..o.sections.len()).map(|_| None).collect();
    if !o
        .sections
        .iter()
        .any(|section| section.characteristics & IMAGE_SCN_LNK_COMDAT != 0)
    {
        return Ok(info);
    }
    // GNU COFF can put all section definitions before all leaders. Build its
    // per-section fallback index only if the usual adjacent leader is absent.
    let mut fallback_leaders = None;
    for (i, sym) in o.symbols.iter().enumerate() {
        if sym.aux_count == 0
            || sym.section_number <= 0
            || sym.storage_class != IMAGE_SYM_CLASS_STATIC
            || sym.value != 0
            || sym.sym_type != 0
        {
            continue;
        }
        let sidx = sym.section_number as usize - 1;
        if sidx >= o.sections.len() || o.sections[sidx].characteristics & IMAGE_SCN_LNK_COMDAT == 0
        {
            continue;
        }
        let aux = o.first_aux_record(i).with_context(|| {
            format!("{}: COMDAT section {sidx} has no auxiliary record", o.name)
        })?;
        if info[sidx].is_some() {
            bail!(
                "{}: COMDAT section {} has multiple section-definition symbols",
                o.name,
                sidx + 1
            );
        }
        let selection = aux[14];
        if selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE {
            let parent = u32::from_le_bytes([aux[12], aux[13], aux[16], aux[17]]) as usize;
            if parent == 0 || parent > o.sections.len() || parent - 1 == sidx {
                bail!(
                    "{}: COMDAT section {} has invalid associative parent {}",
                    o.name,
                    sidx + 1,
                    parent
                );
            }
            info[sidx] = Some(Comdat::Associative {
                parent: InputSectionId::from_usize_unchecked(parent - 1),
            });
        } else if matches!(
            selection,
            IMAGE_COMDAT_SELECT_NODUPLICATES
                | IMAGE_COMDAT_SELECT_ANY
                | IMAGE_COMDAT_SELECT_SAME_SIZE
                | IMAGE_COMDAT_SELECT_EXACT_MATCH
                | IMAGE_COMDAT_SELECT_LARGEST
        ) {
            // LLVM/MSVC normally place the external leader immediately after
            // the section-definition symbol and its aux record. GNU COFF puts
            // all section definitions in one block and the external leaders
            // later, so fall back to the first external defined in this same
            // section. GNU unwind fragments (`.xdata$func`/`.pdata$func`) have
            // no external symbol at all; for those the unique full section
            // name is the COMDAT key.
            let leader_idx = i + 1 + sym.aux_count as usize;
            let immediate = o.symbols.get(leader_idx).filter(|leader| {
                leader.section_number as usize == sidx + 1
                    && leader.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            });
            let leader = if let Some(leader) = immediate {
                Some(leader)
            } else {
                let leaders = fallback_leaders.get_or_insert_with(|| {
                    // COFF symbol counts are u32; MAX cannot be a valid index.
                    // Keep the cold per-section fallback compact instead of a
                    // 24-byte (Option<usize>, bool) tuple for every section.
                    let mut index = vec![(u32::MAX, false); o.sections.len()];
                    for (symbol_index, symbol) in o.symbols.iter().enumerate() {
                        if symbol.section_number <= 0 {
                            continue;
                        }
                        let Some((external, local)) =
                            index.get_mut(symbol.section_number as usize - 1)
                        else {
                            continue;
                        };
                        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && *external == u32::MAX
                        {
                            *external =
                                u32::try_from(symbol_index).expect("COFF symbol index fits u32");
                        } else if symbol.storage_class == IMAGE_SYM_CLASS_STATIC
                            && symbol.aux_count == 0
                        {
                            *local = true;
                        }
                    }
                    index
                });
                (leaders[sidx].0 != u32::MAX).then(|| &o.symbols[leaders[sidx].0 as usize])
            };
            let key = if let Some(leader) = leader {
                o.symbol_name(leader)
            } else if o.symbols.get(leader_idx).is_some_and(|leader| {
                leader.section_number as usize == sidx + 1
                    && leader.storage_class == IMAGE_SYM_CLASS_STATIC
                    && leader.aux_count == 0
            }) || fallback_leaders.as_ref().is_some_and(|index| index[sidx].1)
            {
                // Clang private constants and MSVC static functions can have
                // local leaders; MSVC may place them after all section records.
                // Their identities cannot collide across objects.
                info[sidx] = Some(Comdat::Unique);
                continue;
            } else if matches!(
                o.section_name_at(sidx),
                name if name.starts_with(b".pdata$") || name.starts_with(b".xdata$")
            ) {
                o.section_name_at(sidx)
            } else {
                bail!(
                    "{}: COMDAT section {} has no external leader symbol",
                    o.name,
                    sidx + 1
                );
            };
            if key.is_empty() {
                bail!("{}: COMDAT section {} has an empty key", o.name, sidx + 1);
            }
            info[sidx] = Some(Comdat::Leader { key, selection });
        } else {
            return Err(bald_error::unsupported(format!(
                "{}: COMDAT section {} has unsupported selection {}",
                o.name,
                sidx + 1,
                selection
            )));
        }
    }
    // GNU PE objects do not consistently emit section-definition symbols for
    // per-function unwind fragments. Their `$` suffix still names the owning
    // `.text$...` COMDAT exactly, so model `.pdata$...` and `.xdata$...` as
    // associative with that code section. This also strengthens GNU objects
    // that encode these fragments as independent ANY COMDATs: the unwind
    // record must follow the selected function body. Build the suffix index
    // lazily: most MSVC objects do not need this fallback, while repeatedly
    // scanning a large Clang/GNU object here would make this pass quadratic.
    let mut text_sections = None;
    for (section, role) in info.iter_mut().enumerate() {
        if o.sections[section].characteristics & IMAGE_SCN_LNK_COMDAT == 0 {
            continue;
        }
        let name = o.section_name_at(section);
        // A suffix is only a GNU fallback. MSVC also uses .xdata$x for
        // independently keyed RTTI records; never replace their real leader
        // or an explicit associative parent with a coincidentally named code
        // section.
        if matches!(role, Some(Comdat::Leader { key, .. }) if *key != name)
            || matches!(role, Some(Comdat::Associative { .. }))
        {
            continue;
        }
        let suffix = name
            .strip_prefix(b".pdata$")
            .or_else(|| name.strip_prefix(b".xdata$"));
        let Some(suffix) = suffix else {
            continue;
        };
        let text_sections = text_sections.get_or_insert_with(|| {
            let mut sections = FxHashMap::default();
            for (section, _) in o.sections.iter().enumerate() {
                if let Some(suffix) = o.section_name_at(section).strip_prefix(b".text$") {
                    sections.entry(suffix).or_insert(section);
                }
            }
            sections
        });
        if let Some(&parent) = text_sections.get(suffix) {
            *role = Some(Comdat::Associative {
                parent: InputSectionId::from_usize_unchecked(parent),
            });
        }
    }
    for (section, (header, role)) in o.sections.iter().zip(&info).enumerate() {
        if header.characteristics & IMAGE_SCN_LNK_COMDAT != 0 && role.is_none() {
            bail!(
                "{}: COMDAT section {} has no valid section-definition symbol",
                o.name,
                section + 1
            );
        }
    }
    Ok(info)
}

#[derive(Clone, Copy)]
struct ComdatWinner {
    input: InputSectionRef,
    selection: u8,
}

fn merge_comdat(
    previous: &mut ComdatWinner,
    mut candidate: ComdatWinner,
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
) -> Result<()> {
    // ANY retains the first definition without inspecting either contribution.
    // Avoid chasing section metadata for the common duplicate-template case.
    if previous.selection == IMAGE_COMDAT_SELECT_ANY
        && candidate.selection == IMAGE_COMDAT_SELECT_ANY
    {
        return Ok(());
    }
    let object = &objects[candidate.input.object().index()];
    let section_index = candidate.input.section().index();
    let Some(Comdat::Leader { key, .. }) = info[candidate.input.object().index()][section_index]
    else {
        unreachable!()
    };
    let previous_object = previous.input.object().index();
    let previous_section = previous.input.section().index();
    // MSVC uses ANY for /GR- vftables and LARGEST for /GR. Mixed
    // RTTI settings are valid; use LARGEST regardless of input order.
    if matches!(
        (previous.selection, candidate.selection),
        (IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_LARGEST)
            | (IMAGE_COMDAT_SELECT_LARGEST, IMAGE_COMDAT_SELECT_ANY)
    ) {
        previous.selection = IMAGE_COMDAT_SELECT_LARGEST;
        candidate.selection = IMAGE_COMDAT_SELECT_LARGEST;
    }
    if previous.selection != candidate.selection {
        bail!(
            "conflicting COMDAT selection for `{}`: {} in {} and {} in {}",
            String::from_utf8_lossy(key),
            previous.selection,
            objects[previous_object].name,
            candidate.selection,
            object.name
        );
    }
    let old = &objects[previous_object].sections[previous_section];
    let new = &object.sections[section_index];
    match candidate.selection {
        IMAGE_COMDAT_SELECT_NODUPLICATES => bail!(
            "duplicate COMDAT `{}` in {} and {}",
            String::from_utf8_lossy(key),
            objects[previous_object].name,
            object.name
        ),
        IMAGE_COMDAT_SELECT_ANY => {}
        IMAGE_COMDAT_SELECT_SAME_SIZE => {
            if old.size_of_raw_data != new.size_of_raw_data {
                bail!(
                    "COMDAT `{}` has different sizes in {} ({}) and {} ({})",
                    String::from_utf8_lossy(key),
                    objects[previous_object].name,
                    old.size_of_raw_data,
                    object.name,
                    new.size_of_raw_data
                );
            }
        }
        IMAGE_COMDAT_SELECT_EXACT_MATCH => {
            if old.size_of_raw_data != new.size_of_raw_data
                || object.section_data(new) != objects[previous_object].section_data(old)
            {
                bail!(
                    "COMDAT `{}` has different contents in {} and {}",
                    String::from_utf8_lossy(key),
                    objects[previous_object].name,
                    object.name
                );
            }
        }
        IMAGE_COMDAT_SELECT_LARGEST => {
            if new.size_of_raw_data > old.size_of_raw_data {
                *previous = candidate;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// Select every leader before output placement. This is necessarily a
/// separate pass: IMAGE_COMDAT_SELECT_LARGEST may replace an earlier input,
/// and all associative sections must follow the final winner rather than the
/// first candidate encountered.
pub fn select_comdats(
    objects: &[CoffObject],
    info: &[Vec<Option<Comdat>>],
) -> Result<Vec<Vec<bool>>> {
    let mut kept: Vec<Vec<bool>> = info
        .par_iter()
        .map(|roles| {
            roles
                .iter()
                .map(|role| role.is_none() || matches!(role, Some(Comdat::Unique)))
                .collect()
        })
        .collect();
    let groups: Vec<_> = info
        .par_iter()
        .enumerate()
        .map(|(object, roles)| {
            roles
                .iter()
                .enumerate()
                .filter_map(|(section, role)| {
                    let Some(Comdat::Leader { key, selection }) = role else {
                        return None;
                    };
                    Some((
                        *key,
                        ComdatWinner {
                            input: InputSectionRef::from_indices_unchecked(object, section),
                            selection: *selection,
                        },
                    ))
                })
                .collect()
        })
        .collect();
    // Each name's candidates retain input order even when independent names
    // are merged concurrently. Preserve the earliest input-order diagnostic.
    let error = std::sync::Mutex::new(None::<((usize, usize), anyhow::Error)>);
    let winners = names::NameMap::from_groups(&groups, |previous, candidate| {
        if let Err(failure) = merge_comdat(previous, candidate, objects, info) {
            let position = (
                candidate.input.object().index(),
                candidate.input.section().index(),
            );
            let mut error = error.lock().unwrap();
            if error.as_ref().is_none_or(|(old, _)| position < *old) {
                *error = Some((position, failure));
            }
        }
    });
    if let Some((_, error)) = error.into_inner().unwrap() {
        return Err(error);
    }

    if winners.len() >= 16384 && rayon::current_num_threads() > 1 {
        let rows: Vec<_> = kept
            .iter_mut()
            .map(|row| bald_parallel_write::SharedMut::new(row))
            .collect();
        winners.par_values().for_each(|winner| {
            // SAFETY: each section supplies exactly one leader key, so winners
            // have distinct input-section identities. All indices came from
            // the corresponding info rows used to allocate `kept` above.
            unsafe {
                rows[winner.input.object().index()].write(winner.input.section().index(), true);
            }
        });
    } else {
        for winner in winners.values() {
            kept[winner.input.object().index()][winner.input.section().index()] = true;
        }
    }
    // Associations never cross object boundaries. Resolve each object's
    // dropped sections and association chains independently, retaining input
    // order when selecting an error.
    let resolved: Vec<Result<()>> = kept
        .par_iter_mut()
        .zip(objects.par_iter())
        .zip(info.par_iter())
        .map(|((kept, object), roles)| resolve_comdat_associations(object, roles, kept))
        .collect();
    for result in resolved {
        result?;
    }
    Ok(kept)
}

fn resolve_comdat_associations(
    object: &CoffObject<'_>,
    roles: &[Option<Comdat<'_>>],
    kept: &mut [bool],
) -> Result<()> {
    for (section, keep) in kept.iter_mut().enumerate() {
        if is_droppable(object, section) {
            *keep = false;
        }
    }
    // 0 = unvisited, 1 = visiting, 2 = resolved. A recursive walk both
    // supports association chains and diagnoses the cycles forbidden by COFF.
    fn resolve(
        section: usize,
        object: &CoffObject<'_>,
        roles: &[Option<Comdat<'_>>],
        kept: &mut [bool],
        state: &mut [u8],
    ) -> Result<bool> {
        if state[section] == 2 {
            return Ok(kept[section]);
        }
        if state[section] == 1 {
            bail!(
                "{}: associative COMDAT cycle reaches section {}",
                object.name,
                section + 1
            );
        }
        state[section] = 1;
        if let Some(Comdat::Associative { parent }) = roles[section] {
            let parent = parent.index();
            if roles[parent].is_none() {
                bail!(
                    "{}: associative COMDAT section {} targets non-COMDAT section {}",
                    object.name,
                    section + 1,
                    parent + 1
                );
            }
            kept[section] = resolve(parent, object, roles, kept, state)?;
        }
        state[section] = 2;
        Ok(kept[section])
    }

    let mut chain_state: Option<Vec<u8>> = None;
    for section in 0..roles.len() {
        let Some(Comdat::Associative { parent }) = roles[section] else {
            continue;
        };
        let parent = parent.index();
        let Some(parent_role) = roles.get(parent).copied().flatten() else {
            bail!(
                "{}: associative COMDAT section {} targets non-COMDAT section {}",
                object.name,
                section + 1,
                parent + 1
            );
        };
        if !matches!(parent_role, Comdat::Associative { .. }) {
            kept[section] = kept[parent];
            continue;
        }
        let state = chain_state.get_or_insert_with(|| vec![0; roles.len()]);
        resolve(section, object, roles, kept, state)?;
    }
    Ok(())
}
#[cfg(test)]
mod comdat_key_tests {
    use super::*;

    fn object_bytes(leader: &[u8], selection: u8, body: &[u8]) -> Vec<u8> {
        // Put the external leader at symbol zero, before its section record,
        // and provide no external leader for the GNU .pdata$ fallback key.
        let table = 20 + 2 * 40 + body.len();
        let strings = table + 5 * 18;
        let string_bytes = if leader.len() > 8 {
            leader.len() + 1
        } else {
            0
        };
        let mut bytes = vec![0; strings + 4 + string_bytes];
        bytes[100..table].copy_from_slice(body);
        bytes[36..40].copy_from_slice(&(body.len() as u32).to_le_bytes());
        bytes[40..44].copy_from_slice(&100u32.to_le_bytes());
        bytes[..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&(table as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&5u32.to_le_bytes());
        for (section, name) in [b".text$a".as_slice(), b".pdata$x"].iter().enumerate() {
            let header = 20 + section * 40;
            bytes[header..header + name.len()].copy_from_slice(name);
            bytes[header + 36..header + 40].copy_from_slice(&IMAGE_SCN_LNK_COMDAT.to_le_bytes());
            let record = table + (1 + section * 2) * 18;
            bytes[record..record + name.len()].copy_from_slice(name);
            bytes[record + 12..record + 14].copy_from_slice(&((section + 1) as u16).to_le_bytes());
            bytes[record + 16] = IMAGE_SYM_CLASS_STATIC;
            bytes[record + 17] = 1;
            bytes[record + 18 + 14] = if section == 0 {
                selection
            } else {
                IMAGE_COMDAT_SELECT_ANY
            };
        }
        if leader.len() <= 8 {
            bytes[table..table + leader.len()].copy_from_slice(leader);
        } else {
            bytes[table + 4..table + 8].copy_from_slice(&4u32.to_le_bytes());
            bytes[strings + 4..strings + 4 + leader.len()].copy_from_slice(leader);
        }
        bytes[table + 12..table + 14].copy_from_slice(&1u16.to_le_bytes());
        bytes[table + 16] = IMAGE_SYM_CLASS_EXTERNAL;
        bytes[strings..strings + 4].copy_from_slice(&((4 + string_bytes) as u32).to_le_bytes());
        bytes
    }

    #[test]
    fn nonadjacent_symbol_zero_and_section_keys_stay_object_local() {
        let bytes = [
            object_bytes(b"first", IMAGE_COMDAT_SELECT_ANY, &[]),
            object_bytes(b"a_long_external_leader", IMAGE_COMDAT_SELECT_ANY, &[]),
            object_bytes(b"first", IMAGE_COMDAT_SELECT_ANY, &[]),
        ];
        let objects: Vec<_> = bytes
            .iter()
            .enumerate()
            .map(|(i, bytes)| CoffObject::parse(format!("object-{i}"), bytes).unwrap())
            .collect();
        let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
        for (i, expected) in [b"first".as_slice(), b"a_long_external_leader", b"first"]
            .iter()
            .enumerate()
        {
            let Some(Comdat::Leader { key, .. }) = roles[i][0] else {
                panic!("missing symbol leader")
            };
            assert_eq!(key, *expected);
            let Some(Comdat::Leader { key, .. }) = roles[i][1] else {
                panic!("missing section leader")
            };
            assert_eq!(key, b".pdata$x");
        }
        assert_eq!(
            select_comdats(&objects, &roles).unwrap(),
            [vec![true, true], vec![true, false], vec![false, false]]
        );
    }

    #[test]
    fn any_duplicates_still_allow_later_largest_promotion() {
        let any = IMAGE_COMDAT_SELECT_ANY;
        let largest = IMAGE_COMDAT_SELECT_LARGEST;
        for (cases, winner) in [
            (vec![(any, 7), (any, 9), (largest, 8)], 2),
            (vec![(any, 4), (largest, 1), (any, 3)], 0),
            (vec![(any, 1), (largest, 2), (any, 3)], 2),
            (vec![(largest, 4), (any, 2), (any, 3)], 0),
        ] {
            let bytes: Vec<_> = cases
                .iter()
                .map(|&(selection, size)| object_bytes(b"mixed", selection, &vec![0x90; size]))
                .collect();
            let objects: Vec<_> = bytes
                .iter()
                .enumerate()
                .map(|(i, bytes)| CoffObject::parse(format!("mixed-{i}"), bytes).unwrap())
                .collect();
            let roles: Vec<_> = objects.iter().map(|o| comdat_info(o).unwrap()).collect();
            let kept = select_comdats(&objects, &roles).unwrap();
            assert_eq!(kept.iter().position(|sections| sections[0]), Some(winner));
            assert_eq!(kept.iter().filter(|sections| sections[0]).count(), 1);
        }
    }
}

/// PE uses the same deterministic growth ladder as ELF incremental links.
pub fn incremental_slot(object: &CoffObject<'_>, index: usize) -> u64 {
    let section = &object.sections[index];
    let name = object.section_name_at(index);
    let eligible = [b".text".as_slice(), b".data", b".rdata", b".xdata"]
        .iter()
        .any(|prefix| {
            name == *prefix
                || name
                    .strip_prefix(*prefix)
                    .is_some_and(|tail| tail.starts_with(b"$"))
        });
    if eligible && section.characteristics & bald_coff::IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 {
        bald_input_types::incremental_slot_of(section.size_of_raw_data as u64)
    } else {
        section.size_of_raw_data.max(section.virtual_size) as u64
    }
}
