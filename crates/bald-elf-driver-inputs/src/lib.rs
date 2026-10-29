pub mod donors;
use anyhow::{Context, Result};
use bald_args_common::{Input, InputKind};
use bald_input as input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_types::{ExpandedInputs, RawInput};
use bald_resolve_defsym::JustSymbol;
use bald_resolve_types as resolve;

/// GNU's leading static switch also selects static executable output, unless
/// a shared output or explicit interpreter policy selects dynamic output.
pub fn static_output(args: &bald_args_elf::LinkArgs<'_, '_>) -> bool {
    args.elf.linking.static_mode
        && !args.elf.linking.ld_lld
        && !args.common.shared
        && !args.elf.layout.dynamic_linker_given
        && !args.elf.layout.dynamic_linker.is_empty()
}

pub fn load_just_symbols(
    input_context: &InputContext<'_>,
    paths: &[String],
) -> Result<Vec<JustSymbol>> {
    use std::path::Path;
    let mut out = Vec::new();
    for path in paths {
        let p = Path::new(path);
        let data =
            mmap_input(input_context, p).with_context(|| format!("--just-symbols {path}"))?;
        // ELF32 and big-endian files are read as the 64-bit little-endian
        // form every other input is turned into.
        let data = if bald_input_elf32::needs_transcoding(data) {
            bald_input_elf32::transcode(input_context.storage(), path, data)
                .with_context(|| format!("--just-symbols {path}"))?
        } else {
            data
        };
        out.extend(parse_just_symbols(path, data, input_context.lld())?);
    }
    Ok(out)
}

/// Each global's name, address, type, size, visibility and source section class.
fn parse_just_symbols(path: &str, data: &[u8], lld: bool) -> Result<Vec<JustSymbol>> {
    use bald_elf_abi::{Ehdr, Shdr, Sym};
    use bald_elf_types::{
        ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHT_DYNSYM, SHT_SYMTAB, STB_LOCAL,
    };

    let header_bytes = data
        .get(..std::mem::size_of::<Ehdr>())
        .with_context(|| format!("--just-symbols {path}: not an ELF file"))?;
    let ehdr: Ehdr = bytemuck::try_pod_read_unaligned(header_bytes)
        .map_err(|_| anyhow::anyhow!("--just-symbols {path}: invalid ELF header"))?;
    if ehdr.e_ident[..4] != ELF_MAGIC
        || ehdr.e_ident[4] != ELFCLASS64
        || ehdr.e_ident[5] != ELFDATA2LSB
        || ehdr.e_ident[6] != EV_CURRENT
    {
        anyhow::bail!("--just-symbols {path}: not a supported 64-bit ELF file");
    }

    if !lld && ehdr.e_type == bald_elf_types::ET_DYN {
        anyhow::bail!("{path}: --just-symbols may not be used on DSO");
    }
    let file_range = |offset: u64, size: u64| {
        let start = usize::try_from(offset).ok()?;
        let size = usize::try_from(size).ok()?;
        data.get(start..start.checked_add(size)?)
    };
    let section_size = std::mem::size_of::<Shdr>();
    if ehdr.e_shentsize as usize != section_size {
        anyhow::bail!("--just-symbols {path}: bad section-header entry size");
    }
    let section_bytes = file_range(ehdr.e_shoff, (ehdr.e_shnum as u64) * section_size as u64)
        .with_context(|| format!("--just-symbols {path}: bad section headers"))?;
    let sections: &[Shdr] = bytemuck::try_cast_slice(section_bytes)
        .map_err(|_| anyhow::anyhow!("--just-symbols {path}: bad section headers"))?;
    // A stripped executable still names its exports through .dynsym,
    // which is the only table it has left to offer.
    let Some(table) = sections
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .or_else(|| sections.iter().find(|s| s.sh_type == SHT_DYNSYM))
    else {
        return Ok(Vec::new());
    };
    if table.sh_entsize as usize != std::mem::size_of::<Sym>() {
        anyhow::bail!("--just-symbols {path}: bad symbol-table entry size");
    }
    let strtab_header = sections
        .get(table.sh_link as usize)
        .with_context(|| format!("--just-symbols {path}: bad symbol string table"))?;
    let strtab = file_range(strtab_header.sh_offset, strtab_header.sh_size)
        .with_context(|| format!("--just-symbols {path}: bad symbol string table"))?;
    let symbol_bytes = file_range(table.sh_offset, table.sh_size)
        .with_context(|| format!("--just-symbols {path}: bad symbol table"))?;
    let symbols: &[Sym] = bytemuck::try_cast_slice(symbol_bytes)
        .map_err(|_| anyhow::anyhow!("--just-symbols {path}: bad symbol table"))?;

    let mut out = Vec::new();
    for symbol in symbols {
        if symbol.is_undef() || symbol.binding() == STB_LOCAL {
            continue;
        }
        let tail = strtab
            .get(symbol.st_name as usize..)
            .with_context(|| format!("--just-symbols {path}: bad symbol name offset"))?;
        let end = tail
            .iter()
            .position(|&byte| byte == 0)
            .with_context(|| format!("--just-symbols {path}: unterminated symbol name"))?;
        if end != 0 {
            out.push(JustSymbol {
                binding: symbol.binding(),
                common: symbol.is_common(),
                name: tail[..end].to_vec(),
                value: symbol.st_value,
                absolute: symbol.is_abs(),
                sym_type: symbol.sym_type(),
                visibility: symbol.st_other & 3,
                size: symbol.st_size,
            });
        }
    }
    Ok(out)
}

/// Report symbols a shared library on the link line needs and nobody
/// defines: `--no-allow-shlib-undefined`, which is the default when the
/// output is an executable.
///
/// A library's own references are bound at load time, so an executable that
/// links against one has to be able to satisfy them — from its own
/// definitions, from another library on the line, or from the libraries
/// those pull in by DT_NEEDED. That last group is why this is more than a
/// set difference: glibc references the dynamic loader's private symbols,
/// and one library commonly leans on another it names itself. Following the
/// chain is what keeps the check from reporting things that are perfectly
/// resolvable. GNU ld loaded that chain before the link: `kept` holds the
/// libraries it keeps, on the line or loaded for DT_NEEDED, which are
/// checked, and what none of them defines is reported, found or not. Run
/// as ld.lld (`lld`), `kept` holds the libraries on the line whose every
/// DT_NEEDED entry names one on the line too, which is all LLD checks:
/// it loads nothing for DT_NEEDED, and an unseen dependency may define
/// anything. Any library on the line answers their references. Under `warn` (`--warn-unresolved-symbols`) what is missing is
/// reported as warnings.
pub fn check_shlib_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    dynamic_linker: &str,
    (dsos, kept, lld): (
        &[bald_dynamic::SharedObject<'link>],
        &[&bald_dynamic::SharedObject<'link>],
        bool,
    ),
    resolution: &resolve::Resolution<'link>,
    gc_sections: bool,
    warn: bool,
) -> Result<()> {
    use std::path::Path;

    // GCC's libc linker script commonly lists the ELF interpreter as an
    // AS_NEEDED input. Positional selection correctly omits a duplicate
    // DT_NEEDED entry, but the interpreter is still in the process-wide
    // lookup scope and satisfies libc's private `_dl_*` imports.
    let interpreter_soname = Path::new(dynamic_linker)
        .file_name()
        .map(|name| name.as_encoded_bytes());
    let interpreter = (dsos.iter())
        .filter(|dso| interpreter_soname == Some(dso.soname.as_slice()))
        .filter(|dso| !kept.iter().any(|kept| std::ptr::eq(*kept, *dso)));
    // LLD takes a definition from any library on the line, checked or not.
    let providers: Vec<_> = if lld {
        dsos.iter().collect()
    } else {
        kept.iter().copied().chain(interpreter).collect()
    };

    // What is still unaccounted for after the cheap answers: a name another
    // library on the line defines, or one this link defines itself. Almost
    // every link ends here with nothing left, and then no dependency is
    // opened at all.
    // A name `-u` keeps undefined is the executable's own reference, which
    // GNU ld leaves to the loader rather than report against the library
    // (unless --gc-sections, where it reports every one). LLD merges the
    // library's reference into the link's weak ones, and checks only a
    // strong undefined symbol.
    // A collected synthetic marker loses its definition, rather than becoming
    // an optional ordinary weak declaration. A kept DSO's strong demand still
    // needs a definition after GC, as LLD's late shared-symbol check requires.
    let collected_markers: rustc_hash::FxHashSet<_> = if lld && gc_sections {
        resolution
            .start_stop_defined
            .iter()
            .filter_map(|id| {
                let global = &resolution.globals[id.index()];
                matches!(global.def, resolve::Definition::WeakUndef).then_some(global.name)
            })
            .collect()
    } else {
        rustc_hash::FxHashSet::default()
    };
    let is_satisfied = |name: &[u8]| {
        resolution.lookup(name).is_some_and(|g| {
            !matches!(
                g.def,
                resolve::Definition::WeakUndef
                    | resolve::Definition::DeferredUndef
                    | resolve::Definition::Dynamic {
                        source: resolve::DynamicSource::UNRESOLVED,
                        ..
                    }
            ) || (lld && g.strong_reference().is_none() && !collected_markers.contains(name))
                || (!lld && !gc_sections && g.strong_reference().is_some())
        }) || providers.iter().any(|d| d.defs.contains_key(name))
            || (lld
                && resolution
                    .lookup(name)
                    .is_none_or(|g| g.strong_reference().is_none())
                && dsos
                    .iter()
                    .flat_map(|dso| &dso.refs)
                    .find(|r| r.kind != bald_dynamic::DsoRefKind::Needed && r.name == name)
                    .is_some_and(|r| r.kind == bald_dynamic::DsoRefKind::Weak))
    };
    // A reference that asks for a version wants a definition of that
    // version: a library's, or an object's `.symver` one. Nothing else
    // answers it, not even the object's plain definition or one a version
    // script versions (`undefined reference to `lfun@V2'`), in GNU ld and
    // LLD 23 alike.
    let regular = |def: &resolve::Definition| {
        matches!(
            def,
            resolve::Definition::Section(_)
                | resolve::Definition::Common { .. }
                | resolve::Definition::LinkerDefined
                | resolve::Definition::Absolute { .. }
        )
    };
    let defined = |name: &[u8]| resolution.lookup(name).is_some_and(|g| regular(&g.def));
    let versioned = |name: &[u8], version: &[u8]| -> Option<Vec<u8>> {
        let default = |dso: &&&bald_dynamic::SharedObject| {
            (dso.defs.get(name)).is_some_and(|symbol| symbol.version == Some(version))
        };
        if providers.iter().any(|dso| default(&dso)) {
            return None;
        }
        let key = [name, b"@", version].concat();
        let found = providers.iter().any(|dso| dso.defs.contains_key(&key[..]))
            || defined(&key)
            || defined(&[name, b"@@", version].concat());
        (!found).then_some(key)
    };
    let mut open: Vec<(std::borrow::Cow<'link, [u8]>, &str)> = Vec::new();
    for dso in kept {
        for &(name, version) in &dso.strong_undefs {
            match version {
                // LLD 23 reads a version only from a library on the line
                // named as `.gnu.version_r` names it, and checks nothing
                // else: the reference may bind to any `name` at run time.
                Some(version)
                    if lld && !dsos.iter().any(|d| d.soname.as_slice() == version.file) => {}
                Some(version) => {
                    if let Some(key) = versioned(name, version.name) {
                        open.push((key.into(), &dso.name));
                    }
                }
                None if !is_satisfied(name) => open.push((name.into(), &dso.name)),
                None => {}
            }
        }
    }
    report_shlib_undefined(diagnostics, open, warn)
}

fn report_shlib_undefined(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    open: Vec<(std::borrow::Cow<'_, [u8]>, &str)>,
    warn: bool,
) -> Result<()> {
    if open.is_empty() {
        return Ok(());
    }
    let mut missing: Vec<String> = open
        .iter()
        .map(|(name, from)| {
            format!(
                "{from}: undefined reference to `{}'",
                diagnostics.symbol(name)
            )
        })
        .collect();
    missing.sort();
    missing.dedup();
    if warn {
        for text in missing {
            diagnostics.warn(format_args!("{text}"));
        }
        return Ok(());
    }
    anyhow::bail!("{}", diagnostics.apply_error_limit(missing).join("\n"));
}

/// Pattern roots shared with reconstructed IR selection.
pub fn expand_undefined_globs<'link>(
    undefined: &[bald_script_name::Name],
    undefined_globs: &[String],
    lazy_symbols: impl Iterator<Item = &'link [bald_input_types::LazySym<'link>]>,
) -> Vec<bald_script_name::Name> {
    bald_resolve_extract_globs::expand(undefined, undefined_globs, lazy_symbols)
}

/// `.deplibs`: the libraries an object asks the link to include.
///
/// clang writes one for `#pragma comment(lib, "m")`, and the request is a
/// library specifier — resolved the way `-l` is, unless it names a path.
/// bald appends them after the command line's own inputs, which is where a
/// library that satisfies a reference has to be.
///
/// Only selected archive members contribute requests. Repeat selection when
/// those requests add new inputs, before LTO replaces any bitcode metadata.
fn dependent_library_inputs<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    live: Option<&[bool]>,
    command_inputs: &[Input<'_>],
    link_static: bool,
    raw: &[RawInput<'link>],
) -> Result<Vec<Input<'static>>> {
    let mut named: Vec<String> = Vec::new();
    for (index, unit) in raw.iter().enumerate() {
        let obj = match unit {
            RawInput::Object(obj) if obj.has_deplibs => *obj,
            RawInput::Member(member)
                if member.has_deplibs && live.is_some_and(|live| live[index]) =>
            {
                let data = if bald_input_elf32::needs_transcoding(member.data) {
                    bald_input_elf32::transcode(storage, member.name, member.data)?
                } else {
                    member.data
                };
                bald_input_parse::parse_object(storage, member.name, data)?
            }
            RawInput::Lto(unit) if !unit.lazy || live.is_some_and(|live| live[index]) => {
                for name in bald_llvm_deplibs::dependent_libraries(unit.data).unwrap_or_default() {
                    let name = std::str::from_utf8(name).with_context(|| {
                        format!("{}: dependent library holds a non-UTF-8 name", unit.name)
                    })?;
                    if !name.is_empty() && !named.iter().any(|n| n == name) {
                        named.push(name.to_owned());
                    }
                }
                continue;
            }
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => {
                continue;
            }
        };
        for (i, shdr) in obj.sections.iter().enumerate() {
            if shdr.sh_type != bald_elf_types::SHT_LLVM_DEPENDENT_LIBRARIES {
                continue;
            }
            for name in obj.section_bytes(i)?.split(|&b| b == 0) {
                if name.is_empty() {
                    continue;
                }
                let Ok(name) = std::str::from_utf8(name) else {
                    anyhow::bail!("{}: .deplibs holds a non-UTF-8 name", obj.name)
                };
                let name = name.to_owned();
                if !named.contains(&name) {
                    named.push(name);
                }
            }
        }
    }
    // A name the command line already carries is not added twice: `-lm`
    // beside an object asking for `m` is one library, in the position the
    // command line gave it.
    let already =
        |name: &str| -> bool {
            command_inputs.iter().any(|input| match &input.kind {
                InputKind::Lib(lib) => lib == name,
                InputKind::File(path) => std::path::Path::new(path.as_ref())
                    .file_name()
                    .is_some_and(|f| {
                        let f = f.to_string_lossy();
                        f == name || f.starts_with(&format!("lib{name}."))
                    }),
                InputKind::ScriptFile(file) => file
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|file| file == name || file.starts_with(&format!("lib{name}."))),
                InputKind::NativeFile(_) | InputKind::Framework(_) => false,
            })
        };
    Ok(named
        .into_iter()
        .filter(|name| !already(name))
        .map(|name| Input {
            kind: InputKind::Lib(name),
            direct: false,
            script_applied: false,
            as_needed: false,
            copy_needed: false,
            weak: false,
            whole_archive: false,
            link_static,
            binary: false,
            lazy: false,
            group: 0,
        })
        .collect())
}

/// Where a `.deplibs` specifier leads, in lld's order: a path that exists,
/// then that exact file name in a `-L` directory (`-l:name`), then `-lname`.
fn dependent_library_kind(
    name: String,
    exists: impl Fn(&str) -> bool,
    searches: impl Fn(&str) -> bool,
) -> InputKind<'static> {
    let exact = format!(":{name}");
    if exists(&name) {
        InputKind::File(name.into())
    } else if searches(&exact) {
        InputKind::Lib(exact)
    } else if name.contains('/') {
        // Not a library name; fail as the missing file it names.
        InputKind::File(name.into())
    } else {
        InputKind::Lib(name)
    }
}

/// Library requests already considered in this link, including LTO retries.
#[derive(Default)]
pub struct DependentLibraries {
    seen: Option<Box<rustc_hash::FxHashSet<String>>>,
}
impl DependentLibraries {
    /// Expand the `.deplibs` requests of the objects just read and append them,
    /// so the extraction fixpoint and resolution see them as ordinary inputs.
    pub fn append<'link>(
        &mut self,
        input_context: &InputContext<'link>,
        args: &bald_args_elf::LinkArgs<'_, '_>,
        roots: bald_resolve_extract::Roots<'_>,
        raw: &mut Vec<RawInput<'link>>,
        mut source: Option<&[RawInput<'link>]>,
    ) -> Result<usize> {
        let original_len = raw.len();
        if args.elf.output_kind.is_relocatable()
            || !args.elf.linking.dependent_libraries
            || !(input_context.storage().has_dependent_libraries()
                || source.unwrap_or(raw).iter().any(|unit| match unit {
                    RawInput::Object(object) => object.has_deplibs,
                    RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => false,
                }))
        {
            return Ok(raw.len() - original_len);
        }
        bald_input_cache_state::veto_rename(input_context.cache_recorder());
        let mut undefined = expand_undefined_globs(
            &args.elf.dynamic.undefined,
            &args.elf.dynamic.undefined_glob,
            raw.iter().filter_map(|unit| match unit {
                RawInput::Member(member) => Some(member.syms),
                RawInput::Lto(unit) => unit.syms,
                RawInput::Object(_) | RawInput::Dso(_) => None,
            }),
        );
        undefined.extend_from_slice(roots.undefined);
        let roots = bald_resolve_extract::Roots {
            undefined: &undefined,
            ..roots
        };
        let command_inputs = &args.common.inputs;
        let link_static = args.elf.linking.late_static;
        let verbose = args.elf.linking.verbose;
        // The input scripts' SEARCH_DIRs, read by now, extend the path for
        // these as for a later `-l`, as in ld.lld.
        let library_directories = &(args.common.lib_dirs.iter().cloned())
            .chain(input_context.search_dirs())
            .collect::<Vec<_>>();
        loop {
            let scan = source.take().unwrap_or(raw);
            let live = bald_resolve_extract::select_live_raw(input_context.storage(), scan, roots)?;
            let mut extra = dependent_library_inputs(
                input_context.storage(),
                live.as_deref(),
                command_inputs,
                link_static,
                scan,
            )?;
            extra.retain(|input| match &input.kind {
                InputKind::Lib(name) => self
                    .seen
                    .get_or_insert_with(Default::default)
                    .insert(name.clone()),
                InputKind::File(_)
                | InputKind::NativeFile(_)
                | InputKind::ScriptFile(_)
                | InputKind::Framework(_) => true,
            });
            if extra.is_empty() {
                return Ok(raw.len() - original_len);
            }
            let search = bald_input_libsearch::LibrarySearch::new(library_directories);
            for input in &mut extra {
                let InputKind::Lib(name) = &mut input.kind else {
                    continue;
                };
                input.kind = dependent_library_kind(
                    std::mem::take(name),
                    |path| bald_input_libsearch::probe(input_context, path.into()).is_ok(),
                    |spec| search.find(input_context, spec, link_static).is_ok(),
                );
            }
            if verbose {
                for input in &extra {
                    let what = match &input.kind {
                        InputKind::Lib(name) => format!("-l{name}"),
                        InputKind::File(path) => path.to_string(),
                        InputKind::NativeFile(_)
                        | InputKind::ScriptFile(_)
                        | InputKind::Framework(_) => continue,
                    };
                    eprintln!("bald: adding {what}, asked for through .deplibs");
                }
            }
            // A library an object asked for and nobody can find is the same failure
            // as a `-l` nobody can find, said with the reason it was looked for.
            let expanded = input::expand_inputs(
                input_context,
                &extra,
                library_directories,
                static_output(args),
                raw,
            )
            .context("resolving a library an object asked for through .deplibs")?;
            if expanded.is_empty() {
                return Ok(raw.len() - original_len);
            }
            raw.extend(expanded);
        }
    }
}

pub fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    args: &bald_args_elf::LinkArgs<'_, 'arg>,
    known_lengths: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    input_context.script_format.configure(
        args.elf
            .script
            .script_targets
            .first()
            .map(String::as_str)
            .or_else(|| {
                args.elf
                    .optimization
                    .emulation
                    .map(bald_script_targets::canonical_format)
            }),
        args.elf.optimization.big_endian,
    );
    let (inputs, lib_dirs) = (&args.common.inputs, &args.common.lib_dirs);
    // LLD's -static is positional, just like -Bstatic. Keep the leading
    // switch separately for plugin policy and GNU's static-output selection.
    let static_mode = static_output(args);
    let expanded = if args.elf.linking.ld_lld && !args.elf.script.format_events.is_empty() {
        bald_input::expand_inputs_with_format_events(
            input_context,
            inputs,
            lib_dirs,
            static_mode,
            known_lengths,
            &args.elf.script.format_events,
        )
    } else if known_lengths {
        bald_input::expand_inputs_known_lengths_with_stats(
            input_context,
            inputs,
            lib_dirs,
            static_mode,
        )
    } else {
        bald_input::expand_inputs_with_stats(input_context, inputs, lib_dirs, static_mode)
    }?;
    bald_parallel_write::set_prefetch_ahead(
        bald_performance_policy::input::PRODUCTION.prefetch_ahead(expanded.object_bytes),
    );
    Ok(expanded)
}

/// Forced original and wrapper names stay literal, while `__real_X` names X.
/// Extraction must make this redirection before the wrapped GC-root pass.
pub fn literal_wrap_roots(
    roots: &[bald_script_name::Name],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    roots
        .iter()
        .map(|root| {
            if let Some(real) = root.strip_prefix(b"__real_")
                && wrap.iter().any(|name| name.as_bytes() == real)
            {
                real.into()
            } else {
                root.clone()
            }
        })
        .collect()
}

/// LLD wraps option roots for symbol liveness after archive extraction.
pub fn wrap_roots(
    mut roots: Vec<bald_script_name::Name>,
    wrap: &[String],
    lld: bool,
) -> Vec<bald_script_name::Name> {
    if lld && !wrap.is_empty() {
        for root in &mut roots {
            if wrap.iter().any(|name| name.as_bytes() == root.as_bytes()) {
                *root = format!("__wrap_{root}").into();
            } else if let Some(name) = root.strip_prefix(b"__real_")
                && wrap.iter().any(|wrapped| wrapped.as_bytes() == name)
            {
                *root = name.into();
            }
        }
    }
    roots
}

#[cfg(test)]
mod just_symbols_tests {
    use super::parse_just_symbols;
    use bald_elf_abi::{Ehdr, Shdr, Sym};
    use bald_elf_types::{
        ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHN_ABS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL,
    };
    use bald_resolve_defsym::JustSymbol;
    use bytemuck::Zeroable;

    fn symbols_elf() -> Vec<u8> {
        let header_size = std::mem::size_of::<Ehdr>();
        let section_size = std::mem::size_of::<Shdr>();
        let symbol_size = std::mem::size_of::<Sym>();
        let string_offset = header_size + 3 * section_size;
        let symbol_offset = (string_offset + 4 + 7) & !7;
        let mut data = vec![0u8; symbol_offset + 2 * symbol_size];

        let mut ident = [0u8; 16];
        ident[..4].copy_from_slice(&ELF_MAGIC);
        ident[4] = ELFCLASS64;
        ident[5] = ELFDATA2LSB;
        ident[6] = EV_CURRENT;
        let header = Ehdr {
            e_ident: ident,
            e_shoff: header_size as u64,
            e_shentsize: section_size as u16,
            e_shnum: 3,
            ..Ehdr::zeroed()
        };
        data[..header_size].copy_from_slice(bytemuck::bytes_of(&header));

        let sections = [
            Shdr::zeroed(),
            Shdr {
                sh_type: SHT_STRTAB,
                sh_offset: string_offset as u64,
                sh_size: 4,
                ..Shdr::zeroed()
            },
            Shdr {
                sh_type: SHT_SYMTAB,
                sh_offset: symbol_offset as u64,
                sh_size: (2 * symbol_size) as u64,
                sh_link: 1,
                sh_entsize: symbol_size as u64,
                ..Shdr::zeroed()
            },
        ];
        data[header_size..string_offset].copy_from_slice(bytemuck::cast_slice(&sections));
        data[string_offset..string_offset + 4].copy_from_slice(&[0, b'_', 0xff, 0]);

        let symbols = [
            Sym::zeroed(),
            Sym {
                st_name: 1,
                st_info: STB_GLOBAL << 4,
                st_shndx: SHN_ABS,
                st_value: 42,
                ..Sym::zeroed()
            },
        ];
        data[symbol_offset..].copy_from_slice(bytemuck::cast_slice(&symbols));
        data
    }

    #[test]
    fn staged_big_endian_donors_preserve_their_source_target() {
        use bald_input_cache_state::CacheHandles;
        use bald_input_load::{InputContext, mmap_input};
        use bald_input_storage::LinkStorage;
        let mut data = symbols_elf();
        data[5] = 2;
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[18..20].copy_from_slice(&183u16.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        for (at, width) in [
            (16, 2),
            (18, 2),
            (20, 4),
            (40, 8),
            (52, 2),
            (58, 2),
            (60, 2),
        ] {
            data[at..at + width].reverse();
        }
        for index in 0..3 {
            for (field, width) in [
                (0, 4),
                (4, 4),
                (8, 8),
                (16, 8),
                (24, 8),
                (32, 8),
                (40, 4),
                (44, 4),
                (48, 8),
                (56, 8),
            ] {
                let at = 64 + index * 64 + field;
                data[at..at + width].reverse();
            }
        }
        for index in 0..2 {
            for (field, width) in [(0, 4), (6, 2), (8, 8), (16, 8)] {
                let at = 264 + index * 24 + field;
                data[at..at + width].reverse();
            }
        }
        let path = std::env::temp_dir().join(format!("bald-be-donor-{}.o", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        // The small-input reader transcodes before donor construction sees it.
        let staged = mmap_input(&context, &path).unwrap();
        assert_eq!(staged[5], 1);
        assert_eq!(staged[bald_elf_types::EI_TRANSCODED_MSB], 2);
        let file = super::donors::object(&context, path.to_str().unwrap(), true, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            (file.e_machine, file.elf32, file.big_endian),
            (183, false, true)
        );
        assert_eq!(file.gsym_meta_all().len(), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn preserves_non_utf8_symbol_names() {
        assert_eq!(
            parse_just_symbols("symbols", &symbols_elf(), false).unwrap(),
            [JustSymbol {
                binding: STB_GLOBAL,
                common: false,
                name: b"_\xff".to_vec(),
                value: 42,
                absolute: true,
                size: 0,
                sym_type: 0,
                visibility: 0,
            }]
        );
    }

    #[test]
    fn rejects_overflowing_section_table_offsets() {
        let mut data = symbols_elf();
        let mut header: Ehdr = bytemuck::pod_read_unaligned(&data[..std::mem::size_of::<Ehdr>()]);
        header.e_shoff = u64::MAX;
        data[..std::mem::size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&header));
        assert!(parse_just_symbols("symbols", &data, false).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::dependent_library_kind;
    use bald_args_common::InputKind;

    fn kind(name: &str, files: &[&str], in_dirs: &[&str]) -> String {
        let kind = dependent_library_kind(
            name.into(),
            |path| files.contains(&path),
            |spec| in_dirs.contains(&spec),
        );
        match kind {
            InputKind::File(path) => format!("file {path}"),
            InputKind::Lib(name) => format!("-l{name}"),
            InputKind::NativeFile(_) | InputKind::ScriptFile(_) | InputKind::Framework(_) => {
                unreachable!()
            }
        }
    }

    #[test]
    fn deplibs_try_a_path_then_an_exact_name_then_a_library() {
        assert_eq!(kind("foo.lib", &["foo.lib"], &[":foo.lib"]), "file foo.lib");
        assert_eq!(kind("foo.lib", &[], &[":foo.lib"]), "-l:foo.lib");
        assert_eq!(kind("m", &[], &[]), "-lm");
        assert_eq!(kind("sub/x.a", &[], &[]), "file sub/x.a");
    }
}
