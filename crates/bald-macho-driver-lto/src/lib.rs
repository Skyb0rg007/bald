pub mod settings;
mod weak;

use anyhow::{Context, Result};
use bald_input_load::{InputContext, mmap_input};
use bald_llvm_lto::native::{NativeInput, NativeLink};
use bald_llvm_lto::{ModuleSymbolKind, Session};
use bald_macho_driver_archive::extract_archive_members_cached;
use bald_macho_driver_paths::default_lto_library;
use bald_macho_input as macho_input;
use bald_macho_load_types::{LoadRequest, LoadedState};
use bald_macho_names::{NameId, NameTable};
use rustc_hash::FxHashSet;

pub fn run_lto<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
    roots: &[&[u8]],
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    if state.bitcode.is_empty() && state.bitcode_members.is_empty() {
        return Ok(());
    }
    Session::require_support()?;
    let settings = settings::settings(request.options)?;
    let index_only = settings.adapter.index_only;
    let mut unsupported_apple = None;
    let library = match request.options.lto_library.clone() {
        Some(library) => Some(library),
        None => {
            // Archive members count unless only they need a release that is
            // not installed: the link may never extract them.
            let producer =
                |input: &NativeInput<'_>| bald_llvm_irsymtab::producer_major(input.bytes());
            let inputs = state.bitcode.iter().filter_map(producer).max();
            let apple = |input: &NativeInput<'_>| bald_llvm_irsymtab::apple_producer(input.bytes());
            let input_apple = state.bitcode.iter().any(apple);
            let members = || state.bitcode_members.iter().map(|(_, input)| input);
            let all = inputs.max(members().filter_map(producer).max());
            let all_apple = input_apple || members().any(apple);
            let library = match default_lto_library(all, all_apple) {
                Err(error) if inputs < all || input_apple != all_apple => {
                    match default_lto_library(inputs, input_apple) {
                        Ok(Some(library)) => {
                            unsupported_apple = all_apple.then(|| error.to_string());
                            Some(library)
                        }
                        _ => return Err(error),
                    }
                }
                found => found?,
            };
            if let Some(library) = &library
                && input_context.verbose()
            {
                eprintln!("bald: using libLTO {}", library.display());
            }
            library
        }
    }
    .ok_or_else(|| {
        anyhow::anyhow!("this link has LLVM bitcode inputs but no LTO library; pass -lto_library")
    })?;
    mmap_input(input_context, &library)?;
    let backend = [request.llvm_options, &settings.backend].concat();
    let lto = Session::open_with_options(&library, &backend)?;
    mmap_input(input_context, lto.runtime().image())?;

    loop {
        select_bitcode_archive_members(state, roots, &lto)?;
        if let Some(error) = &unsupported_apple
            && state
                .bitcode
                .iter()
                .any(|input| bald_llvm_irsymtab::apple_producer(input.bytes()))
        {
            anyhow::bail!("{error}");
        }
        let native_count = state.objects.len();
        if state.bitcode.is_empty() {
            state.archive_members = extract_archive_members_cached(
                input_context.cache_read(),
                &mut state.objects,
                std::mem::take(&mut state.archive_members),
                request.why_load,
                request.options.demangle,
                roots,
                None,
            )?;
            if state.objects.len() == native_count {
                return Ok(());
            }
            continue;
        }
        weak::select(state, &lto)?;
        let bitcode_count = state.bitcode.len();
        let options = bald_llvm_lto_types::CompileOptions {
            threads: settings.threads.unwrap_or_else(rayon::current_num_threads),
            cache_dir: request.options.lto_cache.as_deref(),
            backend: &backend,
            tuning: None,
        };
        let bitcode: Vec<_> = state.bitcode.iter().collect();
        let mut compilation = lto
            .native_link(&bitcode, options)
            .with_adapter_options(settings.adapter.clone());
        let explicit = request.options.lto_adapter.as_deref();
        let worker = match compilation.adapter(explicit, true, input_context.verbose(), |path| {
            bald_input_load::record_file_probe(input_context, path)
        }) {
            Ok(worker) => Some(worker),
            // No helper can be built for Xcode's libLTO (Apple ships its LLVM
            // without headers), so libLTO compiles on its own.
            Err(error)
                if explicit.is_none()
                    && !settings.need_helper()
                    && NativeLink::no_matching_adapter(&error) =>
            {
                if input_context.verbose() {
                    eprintln!("bald: using libLTO C API without a helper: {error:#}");
                }
                None
            }
            Err(error) => return Err(error),
        };
        let objects = {
            let mut native = std::collections::BTreeSet::new();
            for object in &state.objects {
                for symbol in &object.symbols {
                    if !symbol.is_stab()
                        && symbol.is_ext()
                        && (!symbol.is_undef() || symbol.is_common())
                    {
                        native.insert(std::str::from_utf8(object.sym_name(symbol))?.to_owned());
                    }
                }
            }
            let preserve = lto_preserve_set(state, request, roots, &lto)?;
            let visible = preserve
                .iter()
                .map(|name| Ok(std::str::from_utf8(name)?.to_owned()))
                .collect::<Result<Vec<_>>>()?;
            let visible_names: FxHashSet<_> = visible.iter().map(String::as_bytes).collect();
            let mut interposable = Vec::new();
            for module in &state.bitcode {
                for (name, flags) in &module.metadata(&lto)?.symbols {
                    if (request.options.flat_namespace || matches!(flags & 0x700, 0x200 | 0x300))
                        && !matches!(flags & 0x3800, 0x800 | 0x1000)
                        && visible_names.contains(name.as_slice())
                    {
                        interposable.push(std::str::from_utf8(name)?.to_owned());
                    }
                }
            }
            match &worker {
                Some(worker) => compilation.compile_adapter(
                    worker,
                    bald_llvm_lto_types::NativeSymbols {
                        definitions: &native.into_iter().collect::<Vec<_>>(),
                        visible: &visible,
                        interposable: &interposable,
                    },
                    true,
                )?,
                // A name a native object also defines stays external, so the
                // native link chooses between the two definitions.
                None => compilation.compile_liblto(
                    &preserve
                        .iter()
                        .chain(native.iter().map(|name| name.as_bytes()))
                        .collect::<Vec<_>>(),
                )?,
            }
        };
        // --thinlto-index-only writes the index files and links nothing.
        if index_only {
            return Ok(());
        }
        // --lto-emit-llvm: the bitcode is the output. ld64.lld writes each
        // task's module to it in turn; the last, as with one ThinLTO job.
        if settings.adapter.emit_llvm {
            let last = objects
                .into_iter()
                .last()
                .context("LTO emitted no bitcode")?;
            state.lto_emitted = Some(input_context.storage().retain(last).as_slice());
            return Ok(());
        }
        let multiple = objects.len() > 1;
        for (i, object) in objects.into_iter().enumerate() {
            let generated = input_context.storage().retain(object).as_slice();
            let path = request.options.object_path_lto.as_ref().map(|path| {
                if multiple || path.is_dir() {
                    path.join(format!("{i}.o"))
                } else {
                    path.clone()
                }
            });
            let name = path
                .as_ref()
                .map_or_else(|| format!("<lto:{i}>"), |p| p.display().to_string());
            if let Some(path) = path {
                state.lto_objects.push((path, generated));
            }
            state.objects.push(
                macho_input::parse_bytes(name, generated)
                    .map_err(bald_error::Error::into_anyhow)?,
            );
        }
        let generated_end = state.objects.len();
        state.archive_members = extract_archive_members_cached(
            input_context.cache_read(),
            &mut state.objects,
            std::mem::take(&mut state.archive_members),
            request.why_load,
            request.options.demangle,
            roots,
            None,
        )?;
        select_bitcode_archive_members(state, roots, &lto)?;
        if state.objects.len() == generated_end && state.bitcode.len() == bitcode_count {
            break;
        }
        // Newly selected native references/definitions must participate in
        // optimization. Keep those inputs, replace only the generated objects.
        state.objects.drain(native_count..generated_end);
        state.lto_objects.clear();
    }
    phase("lto");
    Ok(())
}

fn select_bitcode_archive_members(
    state: &mut LoadedState<'_>,
    roots: &[&[u8]],
    lto: &Session,
) -> Result<()> {
    if state.bitcode_members.is_empty() {
        return Ok(());
    }
    let mut names = NameTable::default();
    let mut live = bald_archive_providers::SymbolState::from_definitions(FxHashSet::default());
    for object in &state.objects {
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = intern_lto_name(&mut names, object.sym_name(symbol))?;
            if !symbol.is_undef() || symbol.is_common() {
                live.define(name);
            } else {
                live.reference(name);
            }
        }
    }
    for root in roots {
        live.reference(intern_lto_name(&mut names, root)?);
    }
    for module in &state.bitcode {
        let mut capacity_exceeded = false;
        module.visit_symbols(lto, |kind, name| {
            if let Some(name) = names.try_intern(name) {
                match kind {
                    ModuleSymbolKind::Defined => live.define(name),
                    ModuleSymbolKind::Undefined => {
                        live.reference(name);
                    }
                }
            } else {
                capacity_exceeded = true;
            }
        })?;
        if capacity_exceeded {
            anyhow::bail!("Mach-O LTO symbol-name count exceeds u32");
        }
    }

    let symbols: Vec<LtoModuleSymbols> = state
        .bitcode_members
        .iter()
        .map(|(_, module)| intern_lto_module_symbols(&mut names, lto, module))
        .collect::<Result<_>>()?;
    let mut selected = vec![false; state.bitcode_members.len()];
    loop {
        let mut progress = false;
        for (index, symbols) in symbols.iter().enumerate() {
            if selected[index]
                || !symbols
                    .defined
                    .iter()
                    .any(|name| live.references().contains(name) && !live.is_defined(name))
            {
                continue;
            }
            selected[index] = true;
            progress = true;
            live.add_definitions(symbols.defined.iter().copied());
            for &name in &symbols.undefined {
                live.reference(name);
            }
        }
        if !progress {
            break;
        }
    }
    for ((name, input), selected) in std::mem::take(&mut state.bitcode_members)
        .into_iter()
        .zip(selected)
    {
        if selected {
            state.bitcode.push(input);
        } else {
            state.bitcode_members.push((name, input));
        }
    }
    Ok(())
}

struct LtoPreserveSet {
    names: NameTable<'static>,
    ids: Vec<NameId>,
}

impl LtoPreserveSet {
    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.ids.iter().map(|&id| self.names.get(id))
    }
}

#[derive(Default)]
struct LtoModuleSymbols {
    defined: Vec<NameId>,
    undefined: Vec<NameId>,
}

fn intern_lto_module_symbols(
    names: &mut NameTable,
    lto: &Session,
    module: &NativeInput<'_>,
) -> Result<LtoModuleSymbols> {
    let mut symbols = LtoModuleSymbols::default();
    let mut capacity_exceeded = false;
    module.visit_symbols(lto, |kind, name| {
        let Some(name) = names.try_intern(name) else {
            capacity_exceeded = true;
            return;
        };
        match kind {
            ModuleSymbolKind::Defined => symbols.defined.push(name),
            ModuleSymbolKind::Undefined => symbols.undefined.push(name),
        }
    })?;
    if capacity_exceeded {
        anyhow::bail!("Mach-O LTO symbol-name count exceeds u32");
    }
    Ok(symbols)
}

#[inline]
fn intern_lto_name(names: &mut NameTable, name: &[u8]) -> Result<NameId> {
    names
        .try_intern(name)
        .context("Mach-O LTO symbol-name count exceeds u32")
}

fn lto_preserve_set(
    state: &LoadedState<'_>,
    request: &LoadRequest<'_, '_>,
    roots: &[&[u8]],
    lto: &Session,
) -> Result<LtoPreserveSet> {
    let mut names = NameTable::default();
    let mut preserve = Vec::new();
    for object in &state.objects {
        for symbol in &object.symbols {
            if !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() {
                preserve.push(intern_lto_name(&mut names, object.sym_name(symbol))?);
            }
        }
    }
    for &root in roots {
        preserve.push(intern_lto_name(&mut names, root)?);
    }
    let exported_patterns = request
        .options
        .exported_symbols
        .as_deref()
        .map(bald_symbol_pattern::bytes::PatternSet::new);
    let unexported_patterns = request
        .options
        .unexported_symbols
        .as_deref()
        .map(bald_symbol_pattern::bytes::PatternSet::new);
    for module in &state.bitcode {
        for (name, flags) in &module.metadata(lto)?.symbols {
            if matches!(flags & 0x700, 0x400 | 0x500) {
                continue;
            }
            let exported = exported_patterns.as_ref().map_or(
                request.shared || request.options.bundle || request.options.export_dynamic,
                |patterns| patterns.matches(name),
            ) && !unexported_patterns
                .as_ref()
                .is_some_and(|patterns| patterns.matches(name));
            if request.relocatable || (exported && !matches!(flags & 0x3800, 0x800 | 0x1000)) {
                preserve.push(intern_lto_name(&mut names, name)?);
            }
        }
    }
    preserve.sort_unstable_by(|&left, &right| names.get(left).cmp(names.get(right)));
    preserve.dedup();
    Ok(LtoPreserveSet {
        names,
        ids: preserve,
    })
}
