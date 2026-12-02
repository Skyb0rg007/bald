use bald_args_common::{Input, InputKind};
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_input_archive as archive;
use std::io::Read;
use std::path::{Path, PathBuf};

use bald_elf_types::Arch as ElfArch;

/// Borrow the loader's ordered path rewrite rules during dispatch.
pub type InputRemap<'a> = &'a (dyn Fn(&Path, usize) -> Option<PathBuf> + Send + Sync);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputFormat {
    Elf,
    Macho,
    Coff,
    Wasm,
}

/// Evidence gathered while choosing a linker backend.
///
/// Detection deliberately does not turn weak evidence into a backend choice:
/// a caller may use [`Detection::Unknown`] for the ELF/linker-script fallback,
/// while an ambiguous raw-bitcode input needs an explicit target hint.
#[cfg_attr(test, derive(Debug))]
pub enum Detection<'input> {
    Recognized(InputFormat),
    Unknown { path: Option<&'input Path> },
    Unreadable(UnreadableInput<'input>),
    AmbiguousBitcode { path: &'input Path },
}

/// A direct input whose header could not be read during backend detection.
#[cfg_attr(test, derive(Debug))]
pub struct UnreadableInput<'input> {
    path: &'input Path,
    source: std::io::Error,
}

impl<'input> UnreadableInput<'input> {
    #[cfg(test)]
    fn path(&self) -> &Path {
        self.path
    }

    pub fn into_parts(self) -> (&'input Path, std::io::Error) {
        (self.path, self.source)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderEvidence {
    Recognized(InputFormat),
    /// A text marker that yields to any recognized object or archive.
    WasmStub,
    Bitcode,
    Unknown,
}

/// Classify the evidence in one small object header without applying a
/// backend fallback.
fn header_evidence(data: &[u8]) -> HeaderEvidence {
    if bald_macho_read::is_macho(data) || bald_macho_fat::is_fat(data) {
        HeaderEvidence::Recognized(InputFormat::Macho)
    } else if (coff::is_coff(data)
        // A machine-neutral header with no sections or symbols is also just
        // zero-filled binary data. Let another input establish the backend;
        // an explicitly selected PE backend can still accept the empty object.
        && !(data.get(..4) == Some(&[0; 4]) && data.get(8..16) == Some(&[0; 8])))
        || coff::is_resource(data)
    {
        HeaderEvidence::Recognized(InputFormat::Coff)
    } else if data.starts_with(&bald_elf_types::ELF_MAGIC) {
        HeaderEvidence::Recognized(InputFormat::Elf)
    } else if data.starts_with(b"\0asm") {
        HeaderEvidence::Recognized(InputFormat::Wasm)
    } else if data == b"#STUB" || data.starts_with(b"#STUB\n") || data.starts_with(b"#STUB\r\n") {
        HeaderEvidence::WasmStub
    } else if bald_llvm_lto::is_bitcode(data) {
        // Raw LLVM bitcode is format-neutral. The command normally carries a
        // backend-specific plugin/LTO option, but the host OS is not evidence
        // of the module's target.
        HeaderEvidence::Bitcode
    } else {
        HeaderEvidence::Unknown
    }
}

/// Detect a backend from paths found during a speculative parse or search.
pub fn detect_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> Option<InputFormat> {
    let mut archives = Vec::new();
    let mut saw_wasm_stub = false;
    for path in paths {
        // A later input can establish the format and let its backend
        // diagnose this unreadable input.
        let Ok((header, size)) = read_header(None, path) else { continue };
        let header = &header[..size];
        match header_evidence(header) {
            HeaderEvidence::Recognized(format) => return Some(format),
            HeaderEvidence::WasmStub => saw_wasm_stub = true,
            HeaderEvidence::Bitcode | HeaderEvidence::Unknown => {}
        }
        if header.starts_with(bald_ar::ARCHIVE_MAGIC) || header.starts_with(bald_ar::THIN_MAGIC) {
            archives.push(path);
        }
    }
    archives
        .into_iter()
        .find_map(|archive| {
            let storage = bald_input_storage::LinkStorage::new();
            let context = bald_input_load::InputContext::new(&storage, Default::default(), false, false, None);
            // Inspect large archives through the loader's mapping path so a
            // library-only native link needn't read the full archive to rule out Wasm.
            let data = bald_input_load::mmap_input(&context, archive).ok()?;
            match inspect_archive(&context, archive, data, &mut Metadata::<false>::default()) {
                Detection::Recognized(format) => Some(format),
                Detection::Unknown { .. } | Detection::Unreadable(_) | Detection::AmbiguousBitcode { .. } => None,
            }
        })
        .or(saw_wasm_stub.then_some(InputFormat::Wasm))
}

/// Probe explicit library search paths when no positional input settled the
/// format. Honor native search order before giving a library-only link to Wasm.
#[cold]
pub fn wasm_library_inputs(inputs: &[Input<'_>], dirs: &[PathBuf]) -> bool {
    if dirs.is_empty() || inputs.is_empty() {
        return false;
    }
    let mut paths = Vec::new();
    for input in inputs {
        let InputKind::Lib(name) = &input.kind else { return false };
        if input.binary {
            return false;
        }
        let names = if let Some(exact) = name.strip_prefix(':') {
            vec![exact.to_owned()]
        } else {
            [".so", ".a"]
                .into_iter()
                .skip(usize::from(input.link_static))
                .map(|suffix| format!("lib{name}{suffix}"))
                .collect()
        };
        paths.extend(
            dirs.iter().flat_map(|dir| names.iter().map(move |name| dir.join(name))).find(|path| path.is_file()),
        );
    }
    detect_paths(paths.iter().map(PathBuf::as_path)) == Some(InputFormat::Wasm)
}

fn elf_header_arch(data: &[u8]) -> Option<ElfArch> {
    if !data.starts_with(&bald_elf_types::ELF_MAGIC) {
        return None;
    }
    let machine: [u8; 2] = data.get(18..20)?.try_into().ok()?;
    let machine = match data.get(5)? {
        1 => u16::from_le_bytes(machine),
        2 => u16::from_be_bytes(machine),
        _ => return None,
    };
    ElfArch::from_machine_class(machine, data[4] == bald_elf_types::ELFCLASS32)
}

fn elf_header_dense(data: &[u8]) -> bool {
    if !data.starts_with(&bald_elf_types::ELF_MAGIC) {
        return false;
    }
    let (at, offset) = match data.get(4) {
        Some(1) => (48, 32..36),
        Some(2) => (60, 40..48),
        _ => return false,
    };
    let Some(pair) = data.get(at..at + 2).and_then(|v| v.try_into().ok()) else {
        return false;
    };
    let sections = match data.get(5) {
        Some(1) => u16::from_le_bytes(pair),
        Some(2) => u16::from_be_bytes(pair),
        _ => return false,
    };
    bald_performance_policy::input::PRODUCTION.dense_sections(sections as usize)
        || (sections == 0 && data.get(offset).is_some_and(|v| v.iter().any(|&b| b != 0)))
}

#[derive(Default)]
struct Metadata<const COFF_MACHINE: bool> {
    elf_arch: Option<ElfArch>,
    elf_dense: bool,
    coff_machine: Option<u16>,
}

impl<const COFF_MACHINE: bool> Metadata<COFF_MACHINE> {
    fn record(&mut self, data: &[u8], format: InputFormat) {
        self.elf_arch = elf_header_arch(data);
        self.elf_dense = elf_header_dense(data);
        if COFF_MACHINE && format == InputFormat::Coff && !coff::is_resource(data) {
            use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386};
            let offset = if data.starts_with(&[0, 0, 0xff, 0xff]) { 6 } else { 0 };
            self.coff_machine = bald_binary_read::read_u16_le(data, offset).filter(|&machine| {
                matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_I386)
            });
        }
    }
}

/// An ar envelope is format-neutral. Inspect members only when every concrete
/// command-line input was an archive, so ordinary links pay only one tiny
/// header read. Local storage keeps the archive bytes alive while the parser's
/// borrowed member views are inspected.
fn archive_input_format<'input, const COFF_MACHINE: bool>(
    root: Option<&Path>,
    path: &'input Path,
    metadata: &mut Metadata<COFF_MACHINE>,
    remap: Option<InputRemap<'_>>,
    (lld, position): (bool, usize),
) -> Detection<'input> {
    let mapped = remap.and_then(|remap| remap(path, position));
    let archive_name = mapped.as_deref().unwrap_or(path);
    let data = match std::fs::read(bald_chroot::resolve(root, archive_name)) {
        Ok(data) => data,
        Err(source) => {
            return Detection::Unreadable(UnreadableInput { path, source });
        }
    };
    let storage = bald_input_storage::LinkStorage::new();
    let data = storage.retain(data);
    let input_context = bald_input_load::InputContext::new(
        &storage,
        Default::default(),
        false,
        false,
        remap.map(|f| Box::new(move |path: &Path, _| f(path, position)) as bald_input_load::Remap<'_>),
    )
    .with_chroot(root)
    .with_lld(lld);
    inspect_archive(&input_context, path, data, metadata)
}

fn inspect_archive<'input, 'data, const COFF_MACHINE: bool>(
    input_context: &bald_input_load::InputContext<'data>,
    path: &'input Path,
    data: &'data [u8],
    metadata: &mut Metadata<COFF_MACHINE>,
) -> Detection<'input> {
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    let archive_path = input_context.storage().retain(path.display().to_string());
    let mut saw_bitcode = false;
    let mut recognized = None;
    let mut probe = |header: &[u8]| match header_evidence(header) {
        HeaderEvidence::Recognized(format) => {
            metadata.record(header, format);
            recognized = Some(format);
            !COFF_MACHINE || format != InputFormat::Coff || metadata.coff_machine.is_some()
        }
        HeaderEvidence::Bitcode => {
            saw_bitcode = true;
            false
        }
        HeaderEvidence::WasmStub | HeaderEvidence::Unknown => false,
    };
    if archive::probe_archive(input_context, archive_path, path, data, thin, &mut probe).is_ok()
        && let Some(format) = recognized
    {
        return Detection::Recognized(format);
    }

    // A short-import member is unmistakably COFF but is not itself a COFF
    // object. Regular import libraries can consist entirely of these records.
    if !thin
        && let Ok(archive) = coff_archive::Archive::parse(data)
        && let Some(import) = archive.members.iter().find_map(|(_, member)| match member {
            coff_archive::Member::Import(bytes) => Some(*bytes),
            coff_archive::Member::Coff(_) | coff_archive::Member::Thin(_) | coff_archive::Member::Meta => None,
        })
    {
        if COFF_MACHINE {
            metadata.record(import, InputFormat::Coff);
        }
        return Detection::Recognized(InputFormat::Coff);
    }
    if saw_bitcode { Detection::AmbiguousBitcode { path } } else { Detection::Unknown { path: Some(path) } }
}

fn is_module_definition_path(path: &Path) -> bool {
    path.extension().and_then(std::ffi::OsStr::to_str).is_some_and(|extension| extension.eq_ignore_ascii_case("def"))
}

pub fn is_module_definition_input(definitions: &[PathBuf], path: &Path) -> bool {
    is_module_definition_path(path) || definitions.iter().any(|definition| definition == path)
}

/// Determine the backend once. Archives are skipped while looking for an
/// ordinary object because the same `!<arch>` magic is used by every format;
/// only an archive-only invocation needs the member fallback above.
#[cfg(test)]
fn detect<'input>(inputs: &'input [Input<'_>], pe_definitions: &[PathBuf]) -> Detection<'input> {
    detect_with_elf_arch(None, inputs, pe_definitions).0
}

/// Retain the ELF machine from the same header read used for dispatch. This
/// is a scheduling hint; the input parser still validates every full object
/// and diagnoses unsupported or mixed architectures.
pub fn detect_with_elf_arch<'input>(
    root: Option<&Path>,
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
) -> (Detection<'input>, Option<ElfArch>) {
    let (detection, arch, _) = detect_with_elf_metadata(root, inputs, pe_definitions);
    (detection, arch)
}

/// Reuse the dispatch header to identify dense metadata before workers start.
pub fn detect_with_elf_metadata<'input>(
    root: Option<&Path>,
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
) -> (Detection<'input>, Option<ElfArch>, bool) {
    detect_with_remap(root, inputs, pe_definitions, None, false)
}

/// Inspect the same remapped logical path that the ELF loader will open.
pub fn detect_with_remap<'input>(
    root: Option<&Path>,
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
    remap: Option<InputRemap<'_>>,
    lld: bool,
) -> (Detection<'input>, Option<ElfArch>, bool) {
    let mut metadata = Metadata::<false>::default();
    let detection = detect_inner(root, inputs, pe_definitions, &mut metadata, remap, lld);
    (detection, metadata.elf_arch, metadata.elf_dense)
}

/// Read format and machine evidence for an informational CLI request.
#[cold]
pub fn probe_output_target<'input>(
    root: Option<&Path>,
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
    remap: Option<InputRemap<'_>>,
    lld: bool,
) -> (Detection<'input>, Option<ElfArch>, Option<u16>) {
    let mut metadata = Metadata::<true>::default();
    let detection = detect_inner(root, inputs, pe_definitions, &mut metadata, remap, lld);
    (detection, metadata.elf_arch, metadata.coff_machine)
}

#[expect(clippy::wildcard_enum_match_arm)]
fn detect_inner<'input, const COFF_MACHINE: bool>(
    root: Option<&Path>,
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
    metadata: &mut Metadata<COFF_MACHINE>,
    remap: Option<InputRemap<'_>>,
    lld: bool,
) -> Detection<'input> {
    let mut first_archive: Option<(usize, &Path)> = None;
    let mut first_unknown: Option<&Path> = None;
    let mut first_bitcode: Option<&Path> = None;
    let mut saw_module_definition = false;
    let mut saw_wasm_stub = false;
    let mut saw_coff = false;
    // The first object normally decides, so the first inputs are read in
    // turn; the rest are read in parallel, then judged in order.
    const SERIAL: usize = 16;
    let mut later: Vec<Option<std::io::Result<Header>>> = Vec::new();
    for (index, input) in inputs.iter().enumerate() {
        // A binary input's bytes are payload, even when they resemble another
        // backend. Its lookup (including --remap-inputs) belongs to the loader.
        if input.binary {
            continue;
        }
        let path = match &input.kind {
            InputKind::Framework(_) => return Detection::Recognized(InputFormat::Macho),
            InputKind::Lib(_) => continue,
            InputKind::File(path) => Path::new(path.as_ref()),
            InputKind::NativeFile(path) => path,
            // A literal registration can share a preceding positional INPUT.
            // Its guessed path is not an input until ELF registration binds it.
            InputKind::ScriptFile(file) if file.producer => continue,
            InputKind::ScriptFile(file) => &file.path,
        };
        if is_module_definition_input(pe_definitions, path) {
            saw_module_definition = true;
            continue;
        }
        let read = if index < SERIAL {
            read_remapped_header(root, path, remap, index)
        } else {
            if later.is_empty() {
                later = read_headers(root, &inputs[SERIAL..], pe_definitions, remap, SERIAL);
            }
            later[index - SERIAL].take().expect("every later file input has a header result")
        };
        let (header, n) = match read {
            Ok(header) => header,
            Err(source) => {
                return Detection::Unreadable(UnreadableInput { path, source });
            }
        };
        let header = &header[..n];
        if header.starts_with(bald_ar::ARCHIVE_MAGIC) || header.starts_with(bald_ar::THIN_MAGIC) {
            first_archive.get_or_insert((index, path));
            continue;
        }
        match header_evidence(header) {
            HeaderEvidence::Recognized(format) => {
                if COFF_MACHINE && saw_coff && format != InputFormat::Coff {
                    return Detection::Recognized(InputFormat::Coff);
                }
                metadata.record(header, format);
                if COFF_MACHINE && format == InputFormat::Coff && metadata.coff_machine.is_none() {
                    saw_coff = true;
                    continue;
                }
                return Detection::Recognized(format);
            }
            HeaderEvidence::Bitcode => {
                first_bitcode.get_or_insert(path);
            }
            HeaderEvidence::WasmStub => saw_wasm_stub = true,
            HeaderEvidence::Unknown => {
                first_unknown.get_or_insert(path);
            }
        }
    }
    if let Some((position, path)) = first_archive {
        match archive_input_format(root, path, metadata, remap, (lld, position)) {
            Detection::Unknown { .. } => {
                first_unknown.get_or_insert(path);
            }
            Detection::AmbiguousBitcode { path } => {
                first_bitcode.get_or_insert(path);
            }
            Detection::Recognized(format) if saw_coff && format != InputFormat::Coff => {
                return Detection::Recognized(InputFormat::Coff);
            }
            conclusive => return conclusive,
        };
    }
    // Without a positional script that could supply the registration, a
    // producer-only link can still use its present object's architecture.
    // Missing producers stay deferred to the ELF registration walk.
    if first_unknown.is_none()
        && !saw_module_definition
        && inputs.iter().all(|input| matches!(&input.kind, InputKind::ScriptFile(file) if file.producer))
    {
        for (position, input) in inputs.iter().enumerate() {
            let InputKind::ScriptFile(file) = &input.kind else {
                continue;
            };
            if !file.producer || input.binary {
                continue;
            }
            let Ok((header, n)) = read_remapped_header(root, &file.path, remap, position) else {
                continue;
            };
            if let HeaderEvidence::Recognized(format) = header_evidence(&header[..n]) {
                metadata.record(&header[..n], format);
                return Detection::Recognized(format);
            }
            if header.starts_with(bald_ar::ARCHIVE_MAGIC) || header.starts_with(bald_ar::THIN_MAGIC) {
                let found = archive_input_format(root, &file.path, metadata, remap, (lld, position));
                if matches!(found, Detection::Recognized(_)) {
                    return found;
                }
            }
        }
    }
    if saw_module_definition || saw_coff {
        Detection::Recognized(InputFormat::Coff)
    } else if saw_wasm_stub {
        Detection::Recognized(InputFormat::Wasm)
    } else if let Some(path) = first_bitcode {
        Detection::AmbiguousBitcode { path }
    } else {
        Detection::Unknown { path: first_unknown }
    }
}

/// An input's first bytes and how many were read. Mach-O, fat, ELF,
/// bitcode and ar need at most eight bytes and COFF 20, but bigobj's
/// distinguishing class ID extends beyond that: read the largest supported
/// header. ELF64 needs 64 bytes to retain its section-count hint too.
type Header = ([u8; 64], usize);

fn read_remapped_header(
    root: Option<&Path>,
    path: &Path,
    remap: Option<InputRemap<'_>>,
    position: usize,
) -> std::io::Result<Header> {
    let mapped = remap.and_then(|remap| remap(path, position));
    read_header(root, mapped.as_deref().unwrap_or(path))
}

fn read_header(root: Option<&Path>, path: &Path) -> std::io::Result<Header> {
    let path = bald_chroot::resolve(root, path);
    // Opening a FIFO to sniff it can consume its writer before the actual
    // loader opens it. Leave nonregular streams to the ELF fallback loader.
    if !std::fs::metadata(&path)?.is_file() {
        return Ok(([0; 64], 0));
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0u8; 64];
    let n = file.read(&mut header)?;
    Ok((header, n))
}

/// `read_header` for every file input of `inputs` that detection would read,
/// on up to 16 threads; `None` for the rest.
fn read_headers(
    root: Option<&Path>,
    inputs: &[Input<'_>],
    pe_definitions: &[PathBuf],
    remap: Option<InputRemap<'_>>,
    base: usize,
) -> Vec<Option<std::io::Result<Header>>> {
    let read = |(index, input): (usize, &Input<'_>)| match &input.kind {
        InputKind::NativeFile(path) if !input.binary => Some(read_remapped_header(root, path, remap, base + index)),
        InputKind::ScriptFile(file) if !input.binary && !file.producer => {
            Some(read_remapped_header(root, &file.path, remap, base + index))
        }
        InputKind::File(path) if !input.binary => {
            let path = Path::new(path.as_ref());
            (!is_module_definition_input(pe_definitions, path))
                .then(|| read_remapped_header(root, path, remap, base + index))
        }
        InputKind::File(_)
        | InputKind::NativeFile(_)
        | InputKind::ScriptFile(_)
        | InputKind::Lib(_)
        | InputKind::Framework(_) => None,
    };
    let workers = (inputs.len() / 64).clamp(1, 16);
    if workers == 1 {
        return inputs.iter().enumerate().map(read).collect();
    }
    let chunk = inputs.len().div_ceil(workers);
    let mut headers: Vec<Option<std::io::Result<Header>>> =
        std::iter::repeat_with(|| None).take(inputs.len()).collect();
    bald_execution::threads::scope(|scope| {
        for (part, (out, inputs)) in headers.chunks_mut(chunk).zip(inputs.chunks(chunk)).enumerate() {
            scope.spawn(move || {
                for (index, (out, input)) in out.iter_mut().zip(inputs).enumerate() {
                    *out = read((part * chunk + index, input));
                }
            });
        }
    });
    headers
}

#[cfg(test)]
mod input_format_tests {
    use super::*;
    use bald_binary_read::endian::{ByteOrder, Le};

    #[test]
    fn dense_metadata_hint_handles_both_widths_and_byte_orders() {
        for class in [1, 2] {
            for order in [1, 2] {
                let mut header = [0u8; 64];
                header[..4].copy_from_slice(&bald_elf_types::ELF_MAGIC);
                header[4] = class;
                header[5] = order;
                let at = if class == 1 { 48 } else { 60 };
                for (count, dense) in [(0u16, false), (8_191, false), (8_192, true), (65_535, true)] {
                    let pair = if order == 1 { count.to_le_bytes() } else { count.to_be_bytes() };
                    header[at..at + 2].copy_from_slice(&pair);
                    assert_eq!(elf_header_dense(&header), dense);
                }
                if class == 2 {
                    assert!(!elf_header_dense(&header[..56]));
                }
                header[at..at + 2].fill(0);
                header[if class == 1 { 32 } else { 40 }] = 1;
                assert!(elf_header_dense(&header), "extended count is conservatively dense");
                header[0] = 0;
                assert!(!elf_header_dense(&header));
            }
        }
    }

    use bald_macho_types as macho;

    #[test]
    fn elf_arch_hint_respects_byte_order_and_truncated_headers() {
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(&bald_elf_types::ELF_MAGIC);
        header[4] = 2;
        for endian in [1, 2] {
            header[5] = endian;
            let machine = if endian == 1 {
                bald_elf_types::EM_RISCV.to_le_bytes()
            } else {
                bald_elf_types::EM_RISCV.to_be_bytes()
            };
            header[18..20].copy_from_slice(&machine);
            assert_eq!(elf_header_arch(&header), Some(ElfArch::Riscv64));
            for len in 0..20 {
                assert_eq!(elf_header_arch(&header[..len]), None);
            }
        }
        header[5] = 0;
        assert_eq!(elf_header_arch(&header), None);
    }

    #[test]
    fn retains_elf_arch_for_direct_objects_and_archive_only_links() {
        let dir = tempfile::tempdir().unwrap();
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(&bald_elf_types::ELF_MAGIC);
        header[4] = 2;
        header[5] = 1;
        Le::put_at::<u16>(&mut header, 18, bald_elf_types::EM_RISCV);
        for archived in [false, true] {
            let path = dir.path().join(if archived { "only.a" } else { "input.o" });
            let data = if archived { ar_with_member(&header) } else { header.to_vec() };
            std::fs::write(&path, data).unwrap();
            let path_arg = path.display().to_string();
            let args = bald_args::parse([path_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
            let (detection, arch) = detect_with_elf_arch(None, &args.common.inputs, &[]);
            assert!(matches!(detection, Detection::Recognized(InputFormat::Elf)));
            assert_eq!(arch, Some(ElfArch::Riscv64));
        }
    }

    #[test]
    fn binary_payloads_do_not_select_a_backend_or_require_unmapped_paths() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("blob");
        std::fs::write(&raw, macho::MH_MAGIC_64.to_le_bytes()).unwrap();
        let name = raw.to_str().unwrap();
        let args = bald_args::parse(["-b", "binary", name].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(detect(&args.common.inputs, &[]), Detection::Unknown { path: None }));
        // Include the parallel-header tail: the unreadable logical name may
        // be valid after the loader applies a remap during reproduction.
        let mut inputs = vec![args.common.inputs[0].clone(); 256];
        for input in &mut inputs {
            input.kind = InputKind::File("missing-but-remapped".into());
        }
        assert!(matches!(detect(&inputs, &[]), Detection::Unknown { path: None }));
        assert!(read_headers(None, &inputs, &[], None, 0).iter().all(Option::is_none));
        let native = dir.path().join("native.o");
        std::fs::write(&native, bald_elf_types::ELF_MAGIC).unwrap();
        let args = bald_args::parse([native.to_str().unwrap()].into_iter()).unwrap().continue_value().unwrap();
        inputs.extend(args.common.inputs);
        assert!(matches!(detect(&inputs, &[]), Detection::Recognized(InputFormat::Elf)));
    }

    fn ar_with_member(body: &[u8]) -> Vec<u8> {
        let mut archive = bald_ar::ARCHIVE_MAGIC.to_vec();
        let mut header = [b' '; 60];
        header[..4].copy_from_slice(b"x.o/");
        let size = body.len().to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..].copy_from_slice(b"`\n");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(body);
        if body.len() & 1 != 0 {
            archive.push(b'\n');
        }
        archive
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn archived_format(body: &[u8]) -> InputFormat {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("only.a");
        std::fs::write(&path, ar_with_member(body)).unwrap();
        match archive_input_format(None, &path, &mut Metadata::<false>::default(), None, (false, 0)) {
            Detection::Recognized(format) => format,
            other => panic!("expected recognized archive, got {other:?}"),
        }
    }

    #[test]
    fn recognizes_supported_object_headers() {
        let mut coff_header = [0u8; 20];
        Le::put_at::<u16>(&mut coff_header, 0, bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(header_evidence(&bald_elf_types::ELF_MAGIC), HeaderEvidence::Recognized(InputFormat::Elf));
        assert_eq!(header_evidence(&macho::MH_MAGIC_64.to_le_bytes()), HeaderEvidence::Recognized(InputFormat::Macho));
        assert_eq!(header_evidence(&coff_header), HeaderEvidence::Recognized(InputFormat::Coff));
        assert_eq!(header_evidence(b"\0asm\x01\0\0\0"), HeaderEvidence::Recognized(InputFormat::Wasm));
        assert_eq!(header_evidence(b"#STUB\r\nname: dep"), HeaderEvidence::WasmStub);
        assert_eq!(header_evidence(b"#STUB is an ordinary comment"), HeaderEvidence::Unknown);
        assert_eq!(header_evidence(b"not an object"), HeaderEvidence::Unknown);
        assert_eq!(header_evidence(&[0; 64]), HeaderEvidence::Unknown);
        assert_eq!(header_evidence(b"BC\xc0\xde"), HeaderEvidence::Bitcode);
    }

    #[test]
    fn archive_only_links_use_their_members_format() {
        let mut coff_header = [0u8; 20];
        Le::put_at::<u16>(&mut coff_header, 0, bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(archived_format(&bald_elf_types::ELF_MAGIC), InputFormat::Elf);
        assert_eq!(archived_format(&macho::MH_MAGIC_64.to_le_bytes()), InputFormat::Macho);
        assert_eq!(archived_format(&coff_header), InputFormat::Coff);
        assert_eq!(archived_format(b"\0asm\x01\0\0\0"), InputFormat::Wasm);
    }

    #[test]
    fn archive_members_outweigh_a_wasm_stub_marker() {
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("stub.txt");
        let library = dir.path().join("native.a");
        std::fs::write(&stub, "#STUB\n").unwrap();
        std::fs::write(&library, ar_with_member(&bald_elf_types::ELF_MAGIC)).unwrap();
        let paths = [stub.as_path(), library.as_path()];
        assert_eq!(detect_paths(paths.into_iter()), Some(InputFormat::Elf));
        let args =
            bald_args::parse(paths.map(|path| path.to_str().unwrap()).into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(detect(&args.common.inputs, &[]), Detection::Recognized(InputFormat::Elf)));
    }

    #[test]
    fn import_only_library_is_coff() {
        let names = b"symbol\0fixture.dll\0";
        let mut short_import = vec![0u8; 20 + names.len()];
        Le::put_at::<u16>(&mut short_import, 2, 0xffffu16);
        Le::put_at::<u16>(&mut short_import, 6, bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        Le::put_at(&mut short_import, 12, names.len() as u32);
        Le::put_at::<u16>(&mut short_import, 18, coff_archive::IMPORT_NAME_NAME << 2);
        short_import[20..].copy_from_slice(names);
        assert_eq!(archived_format(&short_import), InputFormat::Coff);
    }

    #[test]
    fn module_definitions_route_to_coff_without_hiding_later_objects() {
        let dir = tempfile::tempdir().unwrap();
        let definition = dir.path().join("exports.DEF");
        std::fs::write(&definition, "EXPORTS forwarded=KERNEL32.Sleep\n").unwrap();
        let def_arg = definition.display().to_string();
        let args = bald_args::parse([def_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(detect(&args.common.inputs, &args.pe.definitions), Detection::Recognized(InputFormat::Coff)));

        let object = dir.path().join("input.obj");
        let mut coff_header = [0u8; 20];
        Le::put_at::<u16>(&mut coff_header, 0, bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        std::fs::write(&object, coff_header).unwrap();
        let object_arg = object.display().to_string();
        let args =
            bald_args::parse([def_arg.as_str(), object_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(detect(&args.common.inputs, &args.pe.definitions), Detection::Recognized(InputFormat::Coff)));
    }

    #[test]
    fn reports_unknown_unreadable_and_ambiguous_inputs_separately() {
        let dir = tempfile::tempdir().unwrap();
        let unknown = dir.path().join("script.ld");
        std::fs::write(&unknown, "SECTIONS {}\n").unwrap();
        let unknown_arg = unknown.display().to_string();
        let args = bald_args::parse([unknown_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::Unknown { path: Some(path) } if path == unknown
        ));

        let bitcode = dir.path().join("input.bc");
        std::fs::write(&bitcode, b"BC\xc0\xde").unwrap();
        let bitcode_arg = bitcode.display().to_string();
        let args = bald_args::parse([bitcode_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::AmbiguousBitcode { path } if path == bitcode
        ));

        let missing = dir.path().join("missing.o");
        let missing_arg = missing.display().to_string();
        let args = bald_args::parse([missing_arg.as_str()].into_iter()).unwrap().continue_value().unwrap();
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::Unreadable(error) if error.path() == missing
        ));
    }
}
