use crate::Options;
use anyhow::{Context, Result, ensure};
use hashbrown::HashMap;

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.

use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_inputs::inputs::EagerInputs;
use bald_wasm_inputs::inputs::LazyInputs;
use bald_wasm_inputs::inputs::PARSE_MIN_BYTES;
use bald_wasm_inputs::inputs::parse_native_inputs;
pub struct LoadedInputs<'ctx, 'a> {
    pub context: &'ctx bald_input_load::InputContext<'a>,
    pub opts: &'ctx Options,
    pub storage: &'a bald_input_storage::LinkStorage,
}
pub struct Loaded<'ctx, 'a> {
    pub archive_pool: Option<bald_wasm_inputs::inputs::ArchivePool>,
    pub environment: bald_env::WorkerConfig,
    pub extraction_rows: Vec<(String, String, String)>,
    pub input_names: Vec<std::borrow::Cow<'ctx, str>>,
    pub lazy: Vec<bald_wasm_archive::archive::Lazy<'a>>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub lto: bald_wasm_lto::lto::Lto<'a>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub shared_definitions: hashbrown::HashMap<String, usize>,
    pub stubs: hashbrown::HashMap<String, Vec<String>>,
}

pub fn run<'ctx, 'a>(input: LoadedInputs<'ctx, 'a>) -> Result<Loaded<'ctx, 'a>> {
    let LoadedInputs {
        context,
        opts,
        storage,
    } = input;
    let mut objects = Vec::new();
    let mut eager = EagerInputs::default();
    let mut lazy = Vec::new();
    let mut pending_lazy = LazyInputs::default();
    let extraction_rows = Vec::new();
    let mut lto = crate::lto::Lto::new();
    let mut libraries = Vec::<crate::dso::Library>::new();
    let mut library_paths = Vec::new();
    // Lookup-only maps: input/library order decides winners, not iteration.
    let mut shared_definitions = HashMap::new();
    let mut stubs = HashMap::<String, Vec<String>>::new();
    let environment = bald_env::workers();
    ensure!(!environment.invalid(), "invalid RAYON_NUM_THREADS");
    let mut archive_pool = None;
    let mut archive_work = 0usize;
    let mut input_names = Vec::new();
    for (input_index, (path, whole)) in opts.inputs.iter().enumerate() {
        input_names.push(path.to_string_lossy());
        let bytes = bald_input_load::mmap_input(context, path).or_else(|error| {
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )?;
            Err(error)
        })?;
        if bytes.starts_with(b"#STUB") {
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )?;
            for line in std::str::from_utf8(bytes)?
                .lines()
                .skip(1)
                .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            {
                let (symbol, deps) = line.split_once(':').context("invalid stub library line")?;
                stubs.insert(
                    symbol.trim().to_owned(),
                    deps.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                );
            }
            continue;
        }
        let library = crate::dso::Library::parse(path, bytes)
            .with_context(|| format!("reading {}", path.display()));
        if !matches!(&library, Ok(None)) {
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )?;
        }
        if let Some(library) = library? {
            ensure!(
                opts.pic(),
                "shared-library inputs currently require --shared or --pie"
            );
            let canonical = path.canonicalize()?;
            if let Some(index) = libraries.iter().position(|old| old.name == library.name) {
                ensure!(
                    library_paths[index] == canonical,
                    "conflicting shared-library dependency name: {}",
                    library.name
                );
                continue;
            }
            library_paths.push(canonical);
            for name in library.exports.keys() {
                shared_definitions
                    .entry(name.clone())
                    .or_insert(libraries.len());
            }
            libraries.push(library);
            continue;
        }
        let thin = bytes.starts_with(bald_ar::THIN_MAGIC);
        if thin || bytes.starts_with(bald_ar::ARCHIVE_MAGIC) {
            // Tiny eager batches cannot repay another parallel join. Finish
            // them before constructing the archive pool, as in the serial path.
            if *whole || (!eager.0.is_empty() && !eager.substantial()) {
                parse_native_inputs(
                    &mut eager,
                    &mut pending_lazy,
                    &mut objects,
                    &mut lazy,
                    opts,
                    environment,
                    &mut archive_pool,
                )?;
            }
            // The shared parser owns GNU/BSD names, thin-member loading and
            // archive fan-out policy. Keep its work in bald's bounded local
            // pool rather than implicitly starting Rayon's global executor.
            // A small inline archive cannot repay pool startup by itself.
            // Count preceding archives as well so interleaved small archives
            // still activate the requested pool once their combined work grows.
            // Thin headers alone do not prove substantial work. Defer pool
            // startup until the mapped members reveal their actual bytes.
            if archive_pool.is_none() {
                archive_work = archive_work.saturating_add(bytes.len());
            }
            if archive_pool.is_none() && (archive_work >= PARSE_MIN_BYTES || eager.substantial()) {
                let eager_bytes: usize = eager.0.iter().map(|(_, bytes)| bytes.len()).sum();
                let pool_bytes = if eager.0.len() > 1 && eager_bytes >= PARSE_MIN_BYTES {
                    eager_bytes
                } else {
                    archive_work
                };
                archive_pool = Some(
                    ArchivePool::with_storage(opts, environment, pool_bytes, Some(storage), 0)
                        .or_else(|error| {
                            parse_native_inputs(
                                &mut eager,
                                &mut pending_lazy,
                                &mut objects,
                                &mut lazy,
                                opts,
                                environment,
                                &mut archive_pool,
                            )?;
                            Err(error)
                        })?,
                );
            }
            let archive_name = storage.retain(path.display().to_string());
            let members = if let Some(pool) = archive_pool.as_ref() {
                pool.install(|| {
                    bald_input_archive::parse_archive_with_unique_names(
                        context,
                        archive_name,
                        bytes,
                        thin,
                    )
                })
            } else {
                bald_input_archive::parse_archive_with_unique_names_serial(
                    context,
                    archive_name,
                    bytes,
                    thin,
                )
            };
            let mut members = members.or_else(|error| {
                parse_native_inputs(
                    &mut eager,
                    &mut pending_lazy,
                    &mut objects,
                    &mut lazy,
                    opts,
                    environment,
                    &mut archive_pool,
                )?;
                Err(error)
            })?;
            input_names.extend(members.iter().map(|m| std::borrow::Cow::Borrowed(m.name)));
            members.retain(|m| !m.name.ends_with(".rmeta)") && !m.name.ends_with(".rmeta"));
            if !whole && members.iter().all(|m| !bald_llvm_lto::is_bitcode(m.data)) {
                // Consecutive native archives share one metadata scan. Rust
                // archives often have just one object, so per-archive joins
                // leave the remaining workers idle. Selection stays ordered.
                pending_lazy
                    .0
                    .extend(members.into_iter().map(|member| (member.name, member.data)));
                continue;
            }
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )?;
            for member in members {
                if bald_llvm_lto::is_bitcode(member.data) {
                    objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    if *whole {
                        lto.add(member.name, member.data, opts)?;
                    } else {
                        let metadata = lto.metadata(member.data, opts)?;
                        lazy.push(crate::archive::Lazy::bitcode(
                            member.name,
                            member.data,
                            metadata,
                        )?);
                    }
                } else if *whole {
                    eager.0.push((member.name.to_owned(), member.data));
                    if opts.trace || opts.verbose {
                        objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    }
                } else {
                    lazy.push(
                        crate::archive::Lazy::new(member.name, member.data)
                            .with_context(|| member.name.to_owned())?,
                    );
                }
            }
        } else if opts.lazy_inputs.contains(&input_index) && !whole {
            if !eager.0.is_empty() && !eager.substantial() {
                parse_native_inputs(
                    &mut eager,
                    &mut pending_lazy,
                    &mut objects,
                    &mut lazy,
                    opts,
                    environment,
                    &mut archive_pool,
                )?;
            }
            let name = storage.retain(path.display().to_string());
            if bald_llvm_lto::is_bitcode(bytes) {
                parse_native_inputs(
                    &mut eager,
                    &mut pending_lazy,
                    &mut objects,
                    &mut lazy,
                    opts,
                    environment,
                    &mut archive_pool,
                )?;
                let metadata = lto.metadata(bytes, opts)?;
                lazy.push(crate::archive::Lazy::bitcode(name, bytes, metadata)?);
            } else {
                pending_lazy.0.push((name, bytes));
            }
        } else if bald_llvm_lto::is_bitcode(bytes) {
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )?;
            lto.add(&path.display().to_string(), bytes, opts)?;
        } else {
            if !pending_lazy.0.is_empty() {
                parse_native_inputs(
                    &mut eager,
                    &mut pending_lazy,
                    &mut objects,
                    &mut lazy,
                    opts,
                    environment,
                    &mut archive_pool,
                )?;
            }
            eager.0.push((path.display().to_string(), bytes));
            if opts.trace || opts.verbose {
                objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
            }
        }
    }
    parse_native_inputs(
        &mut eager,
        &mut pending_lazy,
        &mut objects,
        &mut lazy,
        opts,
        environment,
        &mut archive_pool,
    )?;
    // One large object has no input-level parsing parallelism, but its code
    // still benefits from the shared emission worker budget.
    // Price actual code bytes so a large data-only input stays on its cheap path.
    if archive_pool.is_none() && bald_pool::threads(environment, opts.threads) > 1 {
        let code_bytes: usize = objects
            .iter()
            .flat_map(|object| &object.code)
            .map(|code| code.bytes.len())
            .sum();
        if code_bytes as u64 >= 1024 * 1024 {
            archive_pool = Some(ArchivePool::new(opts, environment, code_bytes)?);
        }
    }

    Ok(Loaded {
        archive_pool,
        environment,
        extraction_rows,
        input_names,
        lazy,
        libraries,
        lto,
        objects,
        shared_definitions,
        stubs,
    })
}
