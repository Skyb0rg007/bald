//! Preserve native inputs independently of GCC IR in GNU partial links.
#![forbid(clippy::pub_use)]
use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
use bald_input_load::InputContext;
use bald_input_types::FileRef;
use bald_output_io::OutputTransaction;

const OBJECT_ONLY: u32 = 0x6fff_fff9;

/// Reuse the normal partial linker, with cache and reports disabled, for the
/// selected native inputs. No second archive extraction or plugin claim occurs.
pub fn prepare<'link>(
    context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'link>,
    run: impl FnOnce(&InputContext<'link>, &OutputTransaction, &LinkArgs<'_, '_>, PreparedLink<'link>) -> Result<()>,
) -> Result<()> {
    if !args.elf.output_kind.is_relocatable() || args.elf.linking.ld_lld || prepared.lto.is_some() {
        return Ok(());
    }
    let is_ir = |file: &FileRef<'_>| file.name_flags.gcc_ir();
    if !prepared.files.iter().any(is_ir) {
        return Ok(());
    }
    let storage = context.storage();
    let mut files = Vec::new();
    let mut indices = Vec::new();
    for (&file, &index) in prepared.files.iter().zip(&prepared.file_indices) {
        if !is_ir(&file) {
            files.push(file);
            indices.push(index);
        } else if let Some(section) = file.sections.iter().position(|s| s.sh_type == OBJECT_ONLY) {
            files.push(bald_input_parse::parse_object(storage, file.name, file.section_bytes(section)?)?);
            indices.push(index);
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    let temporary = tempfile::Builder::new().prefix("bald-native-partial-").tempdir()?;
    let mut common = args.common.clone();
    common.output = temporary.path().join("native.o");
    common.output_name = common.output.clone();
    common.map_file = None;
    common.dependency_file = None;
    common.stats = false;
    let native = PreparedLink {
        lld_symbol_names: Default::default(),
        lld_member_names: Vec::new(),
        lto_undefined: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        early_defined: None,
        undefined: prepared.undefined.clone(),
        archive_counts: Vec::new(),
        archive_members: None,
        files,
        file_indices: indices,
        dsos: Vec::new(),
        dso_indices: Vec::new(),
        load_order: None,
        needed: Default::default(),
        merge_pipeline: None,
        gc_pipeline: None,
        lto: None,
        excluded_lto_symbols: Default::default(),
        layout_prepopulate: None,
        write_workers: None,
    };
    let native_context =
        InputContext::new(storage, bald_input_cache_state::CacheRecorder::disabled(), false, false, None);
    let transaction = OutputTransaction::default();
    run(&native_context, &transaction, &LinkArgs { common: &common, elf: args.elf }, native)?;
    let payload = std::fs::read(transaction.resolve(&common.output))?;
    let image = storage.retain(container(&payload));
    let object = bald_input_parse::parse_object(storage, "<native partial payload>", image.as_slice())?;
    // Nested mixed partial links replace the old embedded object with the
    // newly merged native payload; concatenated ELF images are not an object.
    for file in &mut prepared.files {
        if file.sections.iter().any(|section| section.sh_type == OBJECT_ONLY) {
            let mut sections = file.sections.to_vec();
            for section in &mut sections {
                if section.sh_type == OBJECT_ONLY {
                    section.sh_size = 0;
                }
            }
            let mut replacement = (**file).clone();
            // SAFETY: replacement slices borrow only link-owned storage.
            replacement.sections = unsafe { storage.retain_borrowed(sections) }.as_slice();
            *file = unsafe { storage.retain_borrowed(replacement) };
        }
    }
    prepared.files.push(object);
    prepared.file_indices.push(prepared.file_indices.last().copied().unwrap_or(0));
    Ok(())
}

/// A section-only ELF container matching the native payload's class and byte
/// order. Parsing it through the usual input parser supplies all cached facts.
fn container(payload: &[u8]) -> Vec<u8> {
    let class64 = payload[4] == 2;
    let be = payload[5] == 2;
    let word = if class64 { 8 } else { 4 };
    let (ehsize, shsize, shoff_at, shnum_at, shstr_at, off_at, size_at, align_at) =
        if class64 { (64, 64, 40, 60, 62, 24, 32, 48) } else { (52, 40, 32, 48, 50, 16, 20, 32) };
    let names = b"\0.gnu_object_only\0.shstrtab\0";
    let names_at = ehsize + payload.len();
    let headers = (names_at + names.len()).next_multiple_of(8);
    let mut image = vec![0; headers + 3 * shsize];
    image[..ehsize].copy_from_slice(&payload[..ehsize]);
    image[ehsize..names_at].copy_from_slice(payload);
    image[names_at..names_at + names.len()].copy_from_slice(names);
    let put = |image: &mut [u8], at: usize, width: usize, value: usize| {
        let bytes = if be { (value as u64).to_be_bytes() } else { (value as u64).to_le_bytes() };
        image[at..at + width].copy_from_slice(if be { &bytes[8 - width..] } else { &bytes[..width] });
    };
    put(&mut image, shoff_at, word, headers);
    put(&mut image, shnum_at, 2, 3);
    put(&mut image, shstr_at, 2, 2);
    for (index, name, kind, flags, offset, size) in
        [(1, 1, OBJECT_ONLY as usize, 0x8000_0000, ehsize, payload.len()), (2, 18, 3, 0, names_at, names.len())]
    {
        let at = headers + index * shsize;
        put(&mut image, at, 4, name);
        put(&mut image, at + 4, 4, kind);
        put(&mut image, at + 8, word, flags);
        put(&mut image, at + off_at, word, offset);
        put(&mut image, at + size_at, word, size);
        put(&mut image, at + align_at, word, 1);
    }
    image
}
