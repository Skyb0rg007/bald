use crate::Options;
use anyhow::{Context, Result, ensure};
use bald_wasm_incr_snapshot::record::{InputFile, InputKind};
use bald_wasm_inputs::inputs::{
    ArchivePool, EagerInputs, LazyInputs, PARSE_MIN_BYTES, parse_native_inputs,
};
use hashbrown::HashMap;
use std::borrow::Cow;

pub struct LoadedInputs<'ctx, 'a> {
    pub context: &'ctx bald_input_load::InputContext<'a>,
    pub opts: &'ctx Options,
    pub storage: &'a bald_input_storage::LinkStorage,
}
pub struct Loaded<'ctx, 'a> {
    pub archive_pool: Option<ArchivePool>,
    pub environment: bald_env::WorkerConfig,
    pub input_names: Vec<Cow<'ctx, str>>,
    pub lazy: Vec<bald_wasm_archive::archive::Lazy<'a>>,
    /// For each lazy member, how many eager objects precede it.
    pub lazy_positions: Vec<usize>,
    /// How many eager objects and lazy members precede each bitcode input,
    /// in LTO input order.
    pub bitcode_positions: Vec<(usize, usize)>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    /// How many eager objects, lazy members and bitcode inputs precede each
    /// library.
    pub library_positions: Vec<(usize, usize, usize)>,
    pub lto: bald_wasm_lto::lto::Lto<'a>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub shared_definitions: hashbrown::HashMap<String, usize>,
    pub stubs: hashbrown::HashMap<String, Vec<String>>,
    /// Every input as the link read it, for a patch snapshot.
    pub files: Vec<InputFile<'a>>,
    /// Lazy archive members that are neither Wasm nor bitcode, which
    /// wasm-ld skips with a warning.
    pub skipped_members: Vec<String>,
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
    let mut lto = crate::lto::Lto::new();
    let mut libraries = Vec::<crate::dso::Library>::new();
    let mut library_paths = Vec::new();
    let mut library_positions = Vec::new();
    let mut skipped_members = Vec::new();
    // Lookup-only maps: input/library order decides winners, not iteration.
    let mut shared_definitions = HashMap::new();
    let mut stubs = HashMap::<String, Vec<String>>::new();
    let environment = bald_env::workers();
    ensure!(!environment.invalid(), "invalid RAYON_NUM_THREADS");
    let mut preloaded = crate::heap::preload(context, opts, environment);
    let mut archive_pool = None;
    let mut archive_work = 0usize;
    let mut input_names = Vec::new();
    let mut files = Vec::new();
    // Parse queued native inputs before anything that depends on their order.
    // Queued eager inputs always precede queued lazy ones, so a lazy member
    // follows every object parsed by the time it is queued or flushed.
    let mut lazy_positions = Vec::new();
    let mut bitcode_positions = Vec::new();
    // Before the first bitcode file opens libLTO, the inputs after it say
    // which release libLTO must read; a link that names libLTO skips this.
    let mut noted = opts.lto_library.is_some() || opts.lto_backend.is_some();
    macro_rules! note_inputs {
        ($index:expr, $bytes:expr) => {
            if !noted {
                noted = true;
                lto.note_inputs([$bytes]);
                for (path, _) in &opts.inputs[$index + 1..] {
                    bald_input_load::peek_input(context, path, |data| lto.note_inputs([data]));
                }
            }
        };
    }
    macro_rules! flush {
        () => {
            parse_native_inputs(
                &mut eager,
                &mut pending_lazy,
                &mut objects,
                &mut lazy,
                opts,
                environment,
                &mut archive_pool,
            )
            .map(|()| lazy_positions.resize(lazy.len(), objects.len()))
        };
    }
    for (input_index, (path, whole)) in opts.inputs.iter().enumerate() {
        input_names.push(bald_input_file_name::of_path(path));
        let input = match preloaded.as_mut() {
            Some(inputs) => inputs.next().expect("I/O failures stop the loader"),
            None => bald_input_load::mmap_input(context, path),
        };
        let bytes = input.or_else(|error| {
            flush!()?;
            Err(error)
        })?;
        // Archives replace this with their members, and loose native
        // objects keep it; anything else is opaque to a patch.
        files.push(InputFile {
            path: bald_input_file_name::of_path(path).into_owned(),
            data: bytes,
            kind: InputKind::Opaque,
        });
        if bytes.starts_with(b"#STUB") {
            flush!()?;
            for line in std::str::from_utf8(bytes)?
                .lines()
                .skip(1)
                // LLVM trims ASCII whitespace around records, but only spaces
                // within the colon/comma-separated fields.
                .map(|line| line.trim_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']))
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                // As in wasm-ld, a symbol without a colon has no dependencies.
                let (symbol, deps) = line.split_once(':').unwrap_or((line, ""));
                stubs.insert(
                    symbol.trim_matches(' ').to_owned(),
                    // Empty leading/interior slots are mandatory dependencies;
                    // an empty list or one trailing delimiter adds no slot.
                    deps.split_terminator(',')
                        .map(|name| name.trim_matches(' '))
                        .map(str::to_owned)
                        .collect(),
                );
            }
            continue;
        }
        let library = crate::dso::Library::parse(path, bytes)
            .with_context(|| format!("reading {}", path.display()));
        if !matches!(&library, Ok(None)) {
            flush!()?;
        }
        if let Some(library) = library? {
            ensure!(
                !opts.static_inputs.contains(&input_index),
                "attempted static link of dynamic object {}",
                path.display()
            );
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
            library_positions.push((objects.len(), lazy.len(), bitcode_positions.len()));
            continue;
        }
        let thin = bytes.starts_with(bald_ar::THIN_MAGIC);
        if thin || bytes.starts_with(bald_ar::ARCHIVE_MAGIC) {
            let imports = path.with_extension("imports");
            if imports.is_file() {
                let bytes = bald_input_load::mmap_input(context, &imports)?;
                for name in std::str::from_utf8(bytes)?
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    stubs.entry(name.to_owned()).or_default();
                }
            } else {
                bald_input_cache_state::note_miss(context.cache_recorder(), &imports);
            }
            // Tiny eager batches cannot repay another parallel join. Finish
            // them before constructing the archive pool.
            if *whole || (!eager.0.is_empty() && !eager.substantial()) {
                flush!()?;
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
                            flush!()?;
                            Err(error)
                        })?,
                );
            }
            let archive_name = storage.retain(bald_input_file_name::of_path(path).into_owned());
            let members = if let Some(pool) = archive_pool.as_ref() {
                pool.install(|| {
                    bald_input_archive::parse_archive_with_unique_names_at_path(
                        context,
                        archive_name,
                        path,
                        bytes,
                        thin,
                        true,
                    )
                })
            } else {
                bald_input_archive::parse_archive_with_unique_names_at_path(
                    context,
                    archive_name,
                    path,
                    bytes,
                    thin,
                    false,
                )
            };
            let mut members = members.or_else(|error| {
                flush!()?;
                Err(error)
            })?;
            input_names.extend(members.iter().map(|m| Cow::Borrowed(m.name)));
            if !thin && let Some(file) = files.last_mut() {
                file.kind = InputKind::Archive(members.iter().map(|m| (m.name, m.data)).collect());
            }
            members.retain(|m| !m.name.ends_with(".rmeta)") && !m.name.ends_with(".rmeta"));
            if !whole {
                members.retain(|m| {
                    let usable = m.data.starts_with(b"\0asm") || bald_llvm_lto::is_bitcode(m.data);
                    if !usable {
                        skipped_members.push(bald_input_archive::display_name(m.name).into_owned());
                    }
                    usable
                });
            }
            if !whole && members.iter().all(|m| !bald_llvm_lto::is_bitcode(m.data)) {
                // Consecutive native archives share one metadata scan. Rust
                // archives often have just one object, so per-archive joins
                // leave the remaining workers idle. Selection stays ordered.
                pending_lazy
                    .0
                    .extend(members.into_iter().map(|member| (member.name, member.data)));
                continue;
            }
            flush!()?;
            note_inputs!(input_index, bytes);
            for member in members {
                if bald_llvm_lto::is_bitcode(member.data) {
                    objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    if *whole {
                        lto.add(member.name, member.data, opts)?;
                        bitcode_positions.push((objects.len(), lazy.len()));
                    } else {
                        let metadata = lto.metadata(member.data, opts)?;
                        lazy.push(crate::archive::Lazy::bitcode(
                            member.name,
                            member.data,
                            metadata,
                        )?);
                        lazy_positions.push(objects.len());
                    }
                } else if *whole {
                    eager.0.push((member.name.to_owned(), member.data));
                    if opts.trace || opts.verbose {
                        objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    }
                } else {
                    lazy.push(
                        crate::archive::Lazy::new(member.name, member.data).with_context(|| {
                            bald_input_archive::display_name(member.name).into_owned()
                        })?,
                    );
                    lazy_positions.push(objects.len());
                }
            }
        } else if opts.lazy_inputs.contains(&input_index) && !whole {
            if !eager.0.is_empty() && !eager.substantial() {
                flush!()?;
            }
            let name = storage.retain(bald_input_file_name::of_path(path).into_owned());
            if bald_llvm_lto::is_bitcode(bytes) {
                flush!()?;
                note_inputs!(input_index, bytes);
                let metadata = lto.metadata(bytes, opts)?;
                lazy.push(crate::archive::Lazy::bitcode(name, bytes, metadata)?);
                lazy_positions.push(objects.len());
            } else {
                if let Some(file) = files.last_mut() {
                    file.kind = InputKind::Object;
                }
                pending_lazy.0.push((name, bytes));
            }
        } else if bald_llvm_lto::is_bitcode(bytes) {
            flush!()?;
            note_inputs!(input_index, bytes);
            lto.add(&bald_input_file_name::of_path(path), bytes, opts)?;
            bitcode_positions.push((objects.len(), lazy.len()));
        } else {
            if !pending_lazy.0.is_empty() {
                flush!()?;
            }
            if let Some(file) = files.last_mut() {
                file.kind = InputKind::Object;
            }
            eager
                .0
                .push((bald_input_file_name::of_path(path).into_owned(), bytes));
            if opts.trace || opts.verbose {
                objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
            }
        }
    }
    flush!()?;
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
    if !shared_definitions.is_empty() {
        for (oi, object) in objects.iter_mut().enumerate() {
            for (si, symbol) in object.symbols.iter().enumerate() {
                if symbol.weak()
                    && !symbol.undefined()
                    && !symbol.local()
                    && shared_definitions
                        .get(symbol.name)
                        .is_some_and(|&lib| oi >= library_positions[lib].0)
                {
                    object.shared_weak.push(si);
                }
            }
        }
    }
    Ok(Loaded {
        archive_pool,
        environment,
        input_names,
        lazy,
        lazy_positions,
        bitcode_positions,
        libraries,
        library_positions,
        lto,
        objects,
        shared_definitions,
        stubs,
        files,
        skipped_members,
    })
}
