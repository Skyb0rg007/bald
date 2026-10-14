use anyhow::{Context, Result};
use bald_args_common::{Input, InputKind};
use bald_input as input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_types::RawInput;
use bald_resolve_types as resolve;

pub fn load_just_symbols(
    input_context: &InputContext<'_>,
    paths: &[String],
) -> Result<Vec<(Vec<u8>, u64)>> {
    use std::path::Path;
    let mut out = Vec::new();
    for path in paths {
        let p = Path::new(path);
        let data =
            mmap_input(input_context, p).with_context(|| format!("--just-symbols {path}"))?;
        out.extend(parse_just_symbols(path, data)?);
    }
    Ok(out)
}

fn parse_just_symbols(path: &str, data: &[u8]) -> Result<Vec<(Vec<u8>, u64)>> {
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
    let table = sections
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .or_else(|| sections.iter().find(|s| s.sh_type == SHT_DYNSYM))
        .with_context(|| format!("--just-symbols {path}: no symbol table"))?;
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
            out.push((tail[..end].to_vec(), symbol.st_value));
        }
    }
    Ok(out)
}

pub struct DsoSearchPaths<'a> {
    pub dynamic_linker: &'a str,
    pub libraries: &'a [std::path::PathBuf],
    pub link: &'a [String],
    pub runtime: &'a [String],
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
/// as ld.lld (`lld`), `kept` holds those on the line, the chain is walked
/// here only when the check runs, and an unavailable dependency excuses
/// the rest. Under `warn` (`--warn-unresolved-symbols`) what is missing is
/// reported as warnings.
pub fn check_shlib_undefined<'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    paths: DsoSearchPaths<'_>,
    (dsos, kept, lld): (
        &[bald_dynamic::SharedObject<'link>],
        &[&bald_dynamic::SharedObject<'link>],
        bool,
    ),
    resolution: &resolve::Resolution<'link>,
    gc_sections: bool,
    warn: bool,
) -> Result<()> {
    use std::path::{Path, PathBuf};

    // GCC's libc linker script commonly lists the ELF interpreter as an
    // AS_NEEDED input. Positional selection correctly omits a duplicate
    // DT_NEEDED entry, but the interpreter is still in the process-wide
    // lookup scope and satisfies libc's private `_dl_*` imports.
    let dynamic_linker = paths.dynamic_linker;
    let interpreter_soname = Path::new(dynamic_linker)
        .file_name()
        .map(|name| name.as_encoded_bytes());
    let interpreter = (dsos.iter())
        .filter(|dso| interpreter_soname == Some(dso.soname.as_bytes()))
        .filter(|dso| !kept.iter().any(|kept| std::ptr::eq(*kept, *dso)));
    let providers: Vec<_> = kept.iter().copied().chain(interpreter).collect();

    // What is still unaccounted for after the cheap answers: a name another
    // library on the line defines, or one this link defines itself. Almost
    // every link ends here with nothing left, and then no dependency is
    // opened at all.
    let naked_undefs: rustc_hash::FxHashSet<&[u8]> = resolution
        .strong_dynamic_references
        .iter()
        .filter_map(|&gidx| {
            let global = &resolution.globals[gidx.index()];
            matches!(
                global.def,
                resolve::Definition::WeakUndef | resolve::Definition::DeferredUndef
            )
            .then_some(global.name)
        })
        .collect();
    // A name `-u` keeps undefined is the executable's own reference, which
    // GNU ld leaves to the loader rather than report against the library
    // (unless --gc-sections, where it reports every one).
    let is_satisfied = |name: &[u8]| {
        resolution.lookup(name).is_some_and(|g| {
            !matches!(g.def, resolve::Definition::WeakUndef)
                || (!gc_sections
                    && matches!(g.strong_reference(), Some(resolve::StrongReference::Forced)))
        }) || providers.iter().any(|d| d.defs.contains_key(name))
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
                | resolve::Definition::Absolute(_)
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
            if naked_undefs.contains(name) {
                continue;
            }
            match version {
                // LLD 23 reads a version only from a library on the line
                // named as `.gnu.version_r` names it, and checks nothing
                // else: the reference may bind to any `name` at run time.
                Some(version)
                    if lld && !dsos.iter().any(|d| d.soname.as_bytes() == version.file) => {}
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
    if open.is_empty() || !lld {
        return report_shlib_undefined(diagnostics, open, warn);
    }

    // Something is missing, so the DT_NEEDED chain has to be walked: a
    // library commonly leans on one it names itself rather than one the
    // command line mentions, and those definitions count.
    let mut dirs: Vec<PathBuf> = paths.libraries.to_vec();
    let lib_token = if dsos.first().is_some_and(|dso| dso.elf32) {
        "lib"
    } else {
        "lib64"
    };
    if !dynamic_linker.is_empty()
        && let Some(parent) = Path::new(dynamic_linker).parent()
    {
        dirs.push(input_context.system_path(parent));
    }
    dirs.extend(
        ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
            .iter()
            .map(|path| input_context.system_path(Path::new(path))),
    );
    let mut seen: rustc_hash::FxHashSet<Vec<u8>> = (kept.iter())
        .map(|dso| dso.soname.as_bytes().to_vec())
        .collect();
    if let Some(name) = interpreter_soname {
        seen.insert(name.to_vec());
    }
    let mut queue: Vec<(Vec<u8>, Vec<PathBuf>, String)> = Vec::new();
    let enqueue = |queue: &mut Vec<(Vec<u8>, Vec<PathBuf>, String)>,
                   dso: &bald_dynamic::SharedObject,
                   from: &str| {
        // `$ORIGIN` in a runpath means the directory of the library that
        // carries it, which is the whole reason a sibling layout resolves.
        let origin = Path::new(from)
            .parent()
            .unwrap_or(Path::new("."))
            .to_string_lossy()
            .into_owned();
        let search: Vec<PathBuf> = dso
            .runpath
            .iter()
            .map(|entry| {
                PathBuf::from(
                    String::from_utf8_lossy(entry)
                        .replace("$ORIGIN", &origin)
                        .replace("${ORIGIN}", &origin),
                )
            })
            .collect();
        for name in &dso.needed {
            queue.push((name.to_vec(), search.clone(), from.to_string()));
        }
    };
    for dso in kept {
        enqueue(&mut queue, dso, &dso.name);
    }
    while let Some((name, search, from)) = queue.pop() {
        if open.is_empty() {
            break; // everything accounted for; the rest of the chain is moot
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        let text = String::from_utf8_lossy(&name).into_owned();
        let origin = std::fs::canonicalize(
            Path::new(&from)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        let expand = |entry: &str| {
            PathBuf::from(
                entry
                    .replace("${ORIGIN}", &origin.to_string_lossy())
                    .replace("$ORIGIN", &origin.to_string_lossy())
                    .replace("${LIB}", lib_token)
                    .replace("$LIB", lib_token),
            )
        };
        let link_dirs: Vec<PathBuf> = paths
            .link
            .iter()
            .chain(paths.runtime)
            .flat_map(|entry| entry.split(':'))
            .map(expand)
            .collect();
        let found = link_dirs
            .iter()
            .chain(search.iter())
            .chain(dirs.iter())
            .map(|dir| dir.join(&text))
            .find(|path| {
                if input_context.resolve(path).exists() {
                    true
                } else {
                    bald_input_cache_state::note_miss(input_context.cache_recorder(), path);
                    false
                }
            });
        let Some(path) = found else {
            // An unavailable dependency may supply any remaining import.
            // Like mold and lld, only diagnose a complete dependency closure.
            return Ok(());
        };
        let Ok(data) = mmap_input(input_context, &path) else {
            continue;
        };
        let name = path.display().to_string();
        // A 32-bit library is read in its widened form, like any 32-bit input.
        let data = if bald_input_elf32::needs_transcoding(data) {
            match bald_input_elf32::transcode(input_context.storage(), &name, data) {
                Ok(data) => data,
                Err(_) => continue,
            }
        } else {
            data
        };
        let Ok(dep) = bald_dynamic::SharedObject::parse(
            input_context.storage(),
            name.clone(),
            &text,
            data,
            true,
        ) else {
            continue;
        };
        open.retain(|(sym, _)| !dep.defs.contains_key(&sym[..]));
        enqueue(&mut queue, &dep, &name);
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

/// `--undefined-glob=<pattern>`: every symbol an archive member DEFINES that
/// matches becomes a `-u` name, which is what forces the member in and keeps
/// the symbol afterwards.
///
/// The patterns are expanded against the member summaries before extraction
/// rather than threaded into the fixpoint, because the fixpoint deliberately
/// works in hashes: it has no names to match against, and giving it some
/// would cost every link that never asked.
pub fn expand_undefined_globs<'link>(
    undefined: &[String],
    undefined_globs: &[String],
    lazy_symbols: impl Iterator<Item = &'link [bald_input_types::LazySym<'link>]>,
) -> Vec<String> {
    let mut out = undefined.to_vec();
    if undefined_globs.is_empty() {
        return out;
    }
    let patterns: Vec<bald_symbol_pattern::Pattern> = undefined_globs
        .iter()
        .map(|p| bald_symbol_pattern::Pattern::parse(p))
        .collect();
    let mut seen: rustc_hash::FxHashSet<&[u8]> = Default::default();
    for syms in lazy_symbols {
        for sym in syms {
            let name = match sym {
                bald_input_types::LazySym::Def(n)
                | bald_input_types::LazySym::StrongDef(n)
                | bald_input_types::LazySym::Common(n) => *n,
                _ => continue,
            };
            if patterns.iter().any(|p| p.matches(name)) && seen.insert(name) {
                out.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    out
}

/// `.deplibs`: the libraries an object asks the link to include.
///
/// clang writes one for `#pragma comment(lib, "m")`, and the request is a
/// library specifier — resolved the way `-l` is, unless it names a path.
/// bald appends them after the command line's own inputs, which is where a
/// library that satisfies a reference has to be.
///
/// Only objects the command line named are consulted. Archive summaries do
/// not carry `.deplibs`, and reading an extracted member's request after the
/// fixpoint would be too late for that library to participate in extraction.
fn dependent_library_inputs<'link>(
    command_inputs: &[Input<'_>],
    link_static: bool,
    raw: &[RawInput<'link>],
) -> Result<Vec<Input<'static>>> {
    let mut named: Vec<String> = Vec::new();
    for unit in raw {
        let obj = match unit {
            RawInput::Object(obj) if obj.has_deplibs => obj,
            _ => continue,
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
                _ => false,
            })
        };
    Ok(named
        .into_iter()
        .filter(|name| !already(name))
        .map(|name| Input {
            // An absolute or relative path is used as given; anything else
            // is a `-l` name.
            kind: if name.contains('/') {
                InputKind::File(name.into())
            } else {
                InputKind::Lib(name)
            },
            direct: false,
            as_needed: false,
            weak: false,
            whole_archive: false,
            link_static,
            binary: false,
            lazy: false,
            group: 0,
        })
        .collect())
}

/// Expand the `.deplibs` requests of the objects just read and append them,
/// so the extraction fixpoint and resolution see them as ordinary inputs.
pub fn append_dependent_libraries<'link>(
    input_context: &InputContext<'link>,
    enabled: bool,
    command_inputs: &[Input<'_>],
    link_static: bool,
    verbose: bool,
    library_directories: &[std::path::PathBuf],
    raw: &mut Vec<RawInput<'link>>,
) -> Result<()> {
    if !enabled
        || !raw
            .iter()
            .any(|u| matches!(u, RawInput::Object(o) if o.has_deplibs))
    {
        return Ok(());
    }
    // A request is skipped when a direct input already names that library,
    // so renaming one changes what this link reads.
    bald_input_cache_state::veto_rename(input_context.cache_recorder());
    let extra = dependent_library_inputs(command_inputs, link_static, raw)?;
    if extra.is_empty() {
        return Ok(());
    }
    if verbose {
        for input in &extra {
            let what = match &input.kind {
                InputKind::Lib(name) => format!("-l{name}"),
                InputKind::File(path) => path.to_string(),
                _ => continue,
            };
            eprintln!("bald: adding {what}, asked for through .deplibs");
        }
    }
    // A library an object asked for and nobody can find is the same failure
    // as a `-l` nobody can find, said with the reason it was looked for.
    let expanded =
        input::expand_inputs(input_context, &extra, library_directories, link_static, raw)
            .context("resolving a library an object asked for through .deplibs")?;
    raw.extend(expanded);
    Ok(())
}

#[cfg(test)]
mod just_symbols_tests {
    use super::parse_just_symbols;
    use bald_elf_abi::{Ehdr, Shdr, Sym};
    use bald_elf_types::{
        ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHN_ABS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL,
    };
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
    fn preserves_non_utf8_symbol_names() {
        assert_eq!(
            parse_just_symbols("symbols", &symbols_elf()).unwrap(),
            [(b"_\xff".to_vec(), 42)]
        );
    }

    #[test]
    fn rejects_overflowing_section_table_offsets() {
        let mut data = symbols_elf();
        let mut header: Ehdr = bytemuck::pod_read_unaligned(&data[..std::mem::size_of::<Ehdr>()]);
        header.e_shoff = u64::MAX;
        data[..std::mem::size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&header));
        assert!(parse_just_symbols("symbols", &data).is_err());
    }
}
