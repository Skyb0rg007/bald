mod order;
pub mod settings;
mod weak;

use anyhow::{Context, Result};
use bald_input_load::{InputContext, mmap_input};
use bald_llvm_lto::native::{NativeInput, NativeLink};
use bald_llvm_lto::{ModuleSymbolKind, Session};
use bald_macho_driver_paths::default_lto_library;
use bald_macho_input as macho_input;
use bald_macho_load_types::{LoadRequest, LoadedState};
use bald_macho_names::{NameId, NameTable};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

type DylibExports<'link, 'a> = dyn FnMut(&LoadedState<'link>, &[&[u8]]) -> Result<FxHashMap<Vec<u8>, usize>> + 'a;

pub fn run_lto<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
    roots: &[&[u8]],
    phase: &mut dyn FnMut(&str),
    dylib_exports: &mut DylibExports<'link, '_>,
    autolink: &mut dyn FnMut(&mut LoadedState<'link>) -> Result<bool>,
) -> Result<()> {
    if state.bitcode.is_empty() && state.bitcode_members.is_empty() {
        return Ok(());
    }
    Session::require_support()?;
    let settings = settings::settings(request.options)?;
    let index_only = settings.adapter.index_only;
    let mut eager =
        index_only.then(|| state.bitcode.iter().map(|input| input.bytes().as_ptr() as usize).collect::<FxHashSet<_>>());
    let mut unsupported_apple = None;
    let library = match request.options.lto_library.clone() {
        Some(library) => Some(library),
        None => {
            // Archive members count unless only they need a release that is
            // not installed: the link may never extract them.
            let producer = |input: &NativeInput<'_>| bald_llvm_irsymtab::producer_major(input.bytes());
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
    .ok_or_else(|| anyhow::anyhow!("this link has LLVM bitcode inputs but no LTO library; pass --lto-library"))?;
    mmap_input(input_context, &library)?;
    let backend = [request.llvm_options, &settings.backend].concat();
    let lto = Session::open_with_options(&library, &backend)?;
    mmap_input(input_context, lto.runtime().image())?;

    // This cache belongs to one immutable input arena and one libLTO session.
    // No native-input state or ordinary non-ObjC link needs category metadata.
    let mut objc_members: Option<Box<FxHashMap<(usize, usize), bool>>> =
        request.options.objc_load.then(Default::default);
    let mut native_visible = FxHashSet::default();
    loop {
        select_bitcode_archive_members(state, roots, &lto, objc_members.as_deref_mut(), request, dylib_exports)?;
        if let Some(error) = &unsupported_apple
            && state.bitcode.iter().any(|input| bald_llvm_irsymtab::apple_producer(input.bytes()))
        {
            anyhow::bail!("{error}");
        }
        for module in &state.bitcode {
            let text = std::str::from_utf8(module.linker_options(&lto)?)?;
            let mut tokens = text.split_ascii_whitespace();
            while let Some(option) = tokens.next() {
                if option == "-framework" {
                    if let Some(name) = tokens.next() {
                        state.extra_linker_options.push(vec![option.to_owned(), name.to_owned()]);
                    }
                } else if option.starts_with("-l") {
                    state.extra_linker_options.push(vec![option.to_owned()]);
                }
            }
        }
        let before_autolink = state.bitcode.len();
        if autolink(state)? {
            if let Some(eager) = &mut eager {
                eager.extend(state.bitcode[before_autolink..].iter().map(|input| input.bytes().as_ptr() as usize));
            }
            continue;
        }
        let native_count = state.objects.len();
        if state.bitcode.is_empty() {
            return Ok(());
        }
        if index_only && let Some(order) = &state.input_order {
            state
                .bitcode
                .sort_by_key(|input| order.get(&(input.bytes().as_ptr() as usize)).map(|&(position, _)| position));
        }
        native_visible.extend(weak::select(state, &lto)?);
        let hidden = hidden_definitions(state, &lto)?;
        let bitcode_count = state.bitcode.len();
        let tuning = settings.adapter.save_temps.then(|| bald_llvm_lto_types::Tuning {
            save_macho_objects: true,
            save_temps: Some(bald_llvm_lto_types::SaveTemps { output: request.output.to_owned(), stages: Vec::new() }),
            ..Default::default()
        });
        let options = bald_llvm_lto_types::CompileOptions {
            threads: settings.threads.unwrap_or_else(rayon::current_num_threads),
            cache_dir: request.options.lto_cache.as_deref(),
            backend: &backend,
            tuning: tuning.as_ref(),
        };
        let bitcode = match &eager {
            Some(eager) => order::indices(state, &lto, eager, roots, request.options.objc_load)?,
            None => state.bitcode.iter().collect(),
        };
        let mut compilation = lto.native_link(&bitcode, options).with_adapter_options(settings.adapter.clone());
        let explicit = request.options.lto_adapter.as_deref();
        let worker = match compilation.adapter(explicit, true, input_context.verbose(), |path| {
            bald_input_probe::record_file_probe(input_context, path)
        }) {
            Ok(worker) => Some(worker),
            // No helper can be built for Xcode's libLTO (Apple ships its LLVM
            // without headers), so libLTO compiles on its own.
            Err(error) if explicit.is_none() && !settings.need_helper() && NativeLink::no_matching_adapter(&error) => {
                if input_context.verbose() {
                    eprintln!("bald: using libLTO C API without a helper: {error:#}");
                }
                None
            }
            Err(error) => return Err(error),
        };
        let mut auto_hidden: FxHashMap<&[u8], bool> = FxHashMap::default();
        let mut strong_imports = FxHashSet::default();
        let mut references = FxHashMap::default();
        let objects = {
            let mut native = std::collections::BTreeSet::new();
            for object in &state.objects {
                for symbol in &object.symbols {
                    if !symbol.is_stab() && symbol.is_ext() && (!symbol.is_undef() || symbol.is_common()) {
                        native.insert(std::str::from_utf8(object.sym_name(symbol))?.to_owned());
                    }
                }
            }
            let preserve = lto_preserve_set(state, request, roots, &lto)?;
            let visible =
                preserve.iter().map(|name| Ok(std::str::from_utf8(name)?.to_owned())).collect::<Result<Vec<_>>>()?;
            let visible_names: FxHashSet<_> = visible.iter().map(String::as_bytes).collect();
            let mut interposable = Vec::new();
            let mut provided = FxHashSet::default();
            for module in &state.bitcode {
                for (name, flags) in &module.metadata(&lto)?.symbols {
                    // libLTO can retain a weak declaration's attribute when
                    // merging it with a strong demand from another module.
                    if flags & 0x700 == 0x400 {
                        strong_imports.insert(name.as_slice());
                    }
                    if !state.dylibs.is_empty() && matches!(flags & 0x700, 0x100 | 0x200 | 0x300) {
                        provided.insert(name.as_slice());
                    }
                    if !state.dylibs.is_empty() && matches!(flags & 0x700, 0x400 | 0x500) {
                        let weak = flags & 0x700 == 0x500;
                        references.entry(name.to_vec()).and_modify(|old| *old &= weak).or_insert(weak);
                    }
                    if flags & 0x700 == 0x300 {
                        let may_hide = !native_visible.contains(name.as_slice())
                            && matches!(flags & 0x3800, 0x800 | 0x1000 | 0x2800);
                        auto_hidden.entry(name.as_slice()).and_modify(|hidden| *hidden &= may_hide).or_insert(may_hide);
                    }
                    if (request.options.flat_namespace || matches!(flags & 0x700, 0x200 | 0x300))
                        && !matches!(flags & 0x3800, 0x800 | 0x1000)
                        && visible_names.contains(name.as_slice())
                    {
                        interposable.push(std::str::from_utf8(name)?.to_owned());
                    }
                }
            }
            // A reference satisfied by an input definition never used a dylib,
            // even if LTO removes both that definition and its callers.
            if !references.is_empty() {
                provided.extend(native.iter().map(String::as_bytes));
                references.retain(|name, _| !provided.contains(name.as_slice()));
            }
            match &worker {
                Some(worker) => compilation.compile_adapter(
                    worker,
                    bald_llvm_lto_types::NativeSymbols {
                        linker_redefined: false,
                        definitions: &native.into_iter().collect::<Vec<_>>(),
                        visible: &visible,
                        interposable: &interposable,
                    },
                    true,
                )?,
                // A name a native object also defines stays external, so the
                // native link chooses between the two definitions.
                None => compilation.compile_liblto(
                    &preserve.iter().chain(native.iter().map(|name| name.as_bytes())).collect::<Vec<_>>(),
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
            let last = objects.into_iter().last().context("LTO emitted no bitcode")?;
            state.lto_emitted = Some(input_context.storage().retain(last).as_slice());
            return Ok(());
        }
        // Apply pre-optimization binding to native declarations too. Keep the
        // resolution references separately: they affect dylib loading without
        // making removed code live or diagnosing removed undefined calls.
        for object in &mut state.objects {
            for index in 0..object.symbols.len() {
                let symbol = &object.symbols[index];
                if !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() {
                    let name = object.sym_name(symbol);
                    if let Some(weak) = references.get_mut(name) {
                        *weak &= symbol.n_desc & bald_macho_types::N_WEAK_REF != 0;
                    }
                    if strong_imports.contains(name) {
                        object.symbols[index].n_desc &= !bald_macho_types::N_WEAK_REF;
                    }
                }
            }
        }
        state.lto_references = references.into_iter().collect();
        let multiple = objects.len() > 1;
        for (i, object) in objects.into_iter().enumerate() {
            let generated = input_context.storage().retain(object).as_slice();
            let path = request
                .options
                .object_path_lto
                .as_ref()
                .map(|path| if multiple || path.is_dir() { path.join(format!("{i}.o")) } else { path.clone() });
            let name = path.as_ref().map_or_else(|| format!("<lto:{i}>"), |p| p.display().to_string());
            if let Some(path) = path {
                state.lto_objects.push((path, generated));
            }
            let mut object = macho_input::parse_bytes(name, generated).map_err(bald_error::Error::into_anyhow)?;
            for index in 0..object.symbols.len() {
                let symbol = &object.symbols[index];
                if symbol.is_ext() && symbol.is_undef() && strong_imports.contains(object.sym_name(symbol)) {
                    object.symbols[index].n_desc &= !bald_macho_types::N_WEAK_REF;
                }
                let symbol = &object.symbols[index];
                // Native visibility requirements can make LLVM drop the original
                // canBeOmittedFromSymbolTable marker. Restore it on weak output;
                // the ordinary resolver intersects it with every native copy.
                if symbol.is_ext()
                    && symbol.is_weak_def()
                    && let Some(&may_hide) = auto_hidden.get(object.sym_name(symbol))
                {
                    if may_hide {
                        object.symbols[index].n_desc |= bald_macho_types::N_WEAK_REF;
                    } else {
                        object.symbols[index].n_desc &= !bald_macho_types::N_WEAK_REF;
                    }
                }
                let symbol = &object.symbols[index];
                if symbol.is_ext()
                    && (symbol.is_defined_sect() || symbol.is_common() || symbol.is_absolute())
                    && hidden.contains(object.sym_name(symbol))
                {
                    object.symbols[index].n_type |= bald_macho_types::N_PEXT;
                }
            }
            state.objects.push(object);
        }
        let generated_end = state.objects.len();
        // The mixed native/IR provider table also supplies definitions LLVM
        // internalized, so newly generated references retain archive precedence.
        select_bitcode_archive_members(state, roots, &lto, objc_members.as_deref_mut(), request, dylib_exports)?;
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

fn select_bitcode_archive_members<'link>(
    state: &mut LoadedState<'link>,
    roots: &[&[u8]],
    lto: &Session,
    objc: Option<&mut FxHashMap<(usize, usize), bool>>,
    request: &LoadRequest<'_, '_>,
    dylib_exports: &mut DylibExports<'link, '_>,
) -> Result<()> {
    if state.bitcode_members.is_empty() && state.archive_members.is_empty() {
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

    let mut symbols: Vec<LtoModuleSymbols> = state
        .bitcode_members
        .iter()
        .map(|(_, module)| intern_lto_module_symbols(&mut names, lto, module))
        .collect::<Result<_>>()?;
    let bitcode_count = symbols.len();
    for member in &state.archive_members {
        let native = member.symbols();
        symbols.push(LtoModuleSymbols {
            defined: native
                .defined
                .iter()
                .map(|name| intern_lto_name(&mut names, name.bytes))
                .collect::<Result<_>>()?,
            undefined: native
                .undefined
                .iter()
                .map(|name| intern_lto_name(&mut names, name.bytes))
                .collect::<Result<_>>()?,
        });
    }
    // Resolve all lazy providers together. Separate native and IR scans lose
    // command-line precedence when one archive references the other's names.
    let exports = if state.dylibs.is_empty() {
        FxHashMap::default()
    } else {
        dylib_exports(state, &symbols.iter().flat_map(|s| s.defined.iter().map(|&n| names.get(n))).collect::<Vec<_>>())?
    };
    let position = |data: &[u8]| {
        state
            .input_order
            .as_ref()
            .and_then(|order| order.get(&(data.as_ptr() as usize)))
            .copied()
            .unwrap_or((usize::MAX, 0))
    };
    let positions: Vec<_> = state
        .bitcode_members
        .iter()
        .map(|(_, module)| position(module.bytes()))
        .chain(state.archive_members.iter().map(|member| {
            position(match member {
                bald_macho_load_types::ArchiveMember::Lazy { data, .. } => data,
                bald_macho_load_types::ArchiveMember::Parsed(object) => object.data,
            })
        }))
        .collect();
    let mut providers = FxHashMap::default();
    for (index, symbols) in symbols.iter().enumerate() {
        for &name in &symbols.defined {
            if exports.get(names.get(name)).is_some_and(|&dylib| dylib < positions[index].0) {
                continue;
            }
            let entry = providers.entry(name).or_insert(index);
            if positions[index] < positions[*entry] {
                *entry = index;
            }
        }
    }
    let force_objc = objc.is_some();
    let forced = if let Some(cache) = objc {
        symbols
            .iter()
            .take(bitcode_count)
            .zip(&state.bitcode_members)
            .map(|(symbols, (_, module))| {
                let bytes = module.bytes();
                let key = (bytes.as_ptr() as usize, bytes.len());
                if let Some(&forced) = cache.get(&key) {
                    return Ok(forced);
                }
                let class = symbols.defined.iter().any(|&name| names[name].starts_with(b"_OBJC_CLASS_$_"));
                let forced = class
                    || match lto.has_objc_category(bytes)? {
                        Some(category) => category,
                        None => bald_llvm_irsymtab::bitstream::has_objc_category(bytes)?,
                    };
                cache.insert(key, forced);
                Ok(forced)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let forced = if force_objc { [forced, vec![false; symbols.len() - bitcode_count]].concat() } else { forced };
    let mut order: Vec<_> = (0..symbols.len()).collect();
    order.sort_by_key(|&index| positions[index]);
    let selected = if force_objc {
        select_lto_members::<true, _>(&symbols, &forced, &providers, &order, &mut live)
    } else {
        select_lto_members::<false, _>(&symbols, &forced, &providers, &order, &mut live)
    };
    for ((name, input), &selected) in std::mem::take(&mut state.bitcode_members).into_iter().zip(&selected) {
        if selected {
            state.bitcode.push(input);
        } else {
            state.bitcode_members.push((name, input));
        }
    }
    let mut native = Vec::new();
    for (index, (member, &selected)) in
        std::mem::take(&mut state.archive_members).into_iter().zip(&selected[bitcode_count..]).enumerate()
    {
        if selected {
            if request.why_load
                && let Some(&reason) =
                    symbols[index + bitcode_count].defined.iter().find(|name| live.references().contains(*name))
            {
                println!(
                    "'{}' caused load of {}",
                    bald_macho_names::diagnostic_symbol(&names[reason], request.options.demangle),
                    member.name()
                );
            }
            native.push(member);
        } else {
            state.archive_members.push(member);
        }
    }
    state.objects.extend(
        native.into_par_iter().map(bald_macho_load_types::ArchiveMember::materialize).collect::<Result<Vec<_>>>()?,
    );
    Ok(())
}

// Select the rare force-load policy once, keeping ordinary LTO archive scans
// free of per-member Objective-C flag or vector bounds checks.
fn select_lto_members<const OBJC: bool, S: std::hash::BuildHasher + Default>(
    symbols: &[LtoModuleSymbols],
    forced: &[bool],
    providers: &FxHashMap<NameId, usize>,
    order: &[usize],
    live: &mut bald_archive_providers::SymbolState<NameId, S>,
) -> Vec<bool> {
    let mut selected = vec![false; symbols.len()];
    if OBJC {
        // -ObjC preloads category/class members before lazy extraction.
        for &index in order.iter().filter(|&&index| forced[index]) {
            selected[index] = true;
            live.add_definitions(symbols[index].defined.iter().copied());
            for &name in &symbols[index].undefined {
                live.reference(name);
            }
        }
    }
    loop {
        let mut progress = false;
        for &index in order {
            let symbols = &symbols[index];
            if selected[index]
                || !(OBJC && forced[index])
                    && !symbols.defined.iter().any(|name| {
                        providers.get(name) == Some(&index)
                            && live.references().contains(name)
                            && !live.is_defined(name)
                    })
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
    selected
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
    names.try_intern(name).context("Mach-O LTO symbol-name count exceeds u32")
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
    let exported_patterns =
        request.options.exported_symbols.as_deref().map(bald_symbol_pattern::bytes::PatternSet::new);
    let unexported_patterns =
        request.options.unexported_symbols.as_deref().map(bald_symbol_pattern::bytes::PatternSet::new);
    for module in &state.bitcode {
        let hidden = module.name().is_some_and(|name| {
            state.hidden_archives.iter().any(|path| name.starts_with(&format!("{}(", path.display())))
        });
        for (name, flags) in &module.metadata(lto)?.symbols {
            if matches!(flags & 0x700, 0x400 | 0x500) {
                continue;
            }
            let exported = exported_patterns
                .as_ref()
                .map_or(request.shared || request.options.bundle || request.options.export_dynamic, |patterns| {
                    patterns.matches(name)
                })
                && !unexported_patterns.as_ref().is_some_and(|patterns| patterns.matches(name));

            if request.relocatable
                || (exported
                    && !hidden
                    && !matches!(flags & 0x3800, 0x800 | 0x1000)
                    && (flags & 0x3800 != 0x2800 || exported_patterns.is_some()))
            {
                preserve.push(intern_lto_name(&mut names, name)?);
            }
        }
    }
    preserve.sort_unstable_by(|&left, &right| names.get(left).cmp(names.get(right)));
    preserve.dedup();
    Ok(LtoPreserveSet { names, ids: preserve })
}

fn hidden_definitions(state: &LoadedState<'_>, lto: &Session) -> Result<FxHashSet<Vec<u8>>> {
    let prefixes: Vec<_> = state.hidden_archives.iter().map(|p| format!("{}(", p.display())).collect();
    if prefixes.is_empty() {
        return Ok(FxHashSet::default());
    }
    let mut winners: rustc_hash::FxHashMap<&[u8], (u32, bool)> = Default::default();
    for module in &state.bitcode {
        let hidden = module.name().is_some_and(|name| prefixes.iter().any(|p| name.starts_with(p)));
        for (name, flags) in &module.metadata(lto)?.symbols {
            let kind = flags & 0x700;
            if matches!(kind, 0x400 | 0x500) {
                continue;
            }
            let entry = winners.entry(name).or_insert((kind, hidden));
            if (entry.0 == 0x300 && kind != 0x300) || (entry.0 == 0x200 && kind == 0x100) {
                *entry = (kind, hidden);
            }
        }
    }
    Ok(winners.into_iter().filter(|(_, (_, hidden))| *hidden).map(|(name, _)| name.to_vec()).collect())
}
