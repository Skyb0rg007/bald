use anyhow::{Context, Result};
use bald_args_common::{Input, InputKind};
use bald_args_elf::LinkArgs;
use bald_input as input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_types::RawInput;
use bald_resolve_types as resolve;

pub fn load_just_symbols(
    input_context: &InputContext<'_>,
    paths: &[String],
) -> Result<Vec<(String, u64)>> {
    use bald_elf::{SHT_DYNSYM, SHT_SYMTAB, STB_LOCAL};
    use bald_elf_abi::{Ehdr, Shdr, Sym};
    use std::path::Path;
    let mut out = Vec::new();
    for path in paths {
        let p = Path::new(path);
        let data =
            mmap_input(input_context, p).with_context(|| format!("--just-symbols {path}"))?;
        let ehdr: &Ehdr = bytemuck::from_bytes(
            data.get(..std::mem::size_of::<Ehdr>())
                .with_context(|| format!("--just-symbols {path}: not an ELF file"))?,
        );
        if data.get(..4) != Some(&[0x7f, b'E', b'L', b'F']) {
            anyhow::bail!("--just-symbols {path}: not an ELF file");
        }
        let start = ehdr.e_shoff as usize;
        let count = ehdr.e_shnum as usize;
        let sections: &[Shdr] = data
            .get(start..start + count * std::mem::size_of::<Shdr>())
            .map(bytemuck::cast_slice)
            .with_context(|| format!("--just-symbols {path}: bad section headers"))?;
        // A stripped executable still names its exports through .dynsym,
        // which is the only table it has left to offer.
        let table = sections
            .iter()
            .find(|s| s.sh_type == SHT_SYMTAB)
            .or_else(|| sections.iter().find(|s| s.sh_type == SHT_DYNSYM))
            .with_context(|| format!("--just-symbols {path}: no symbol table"))?;
        let strtab = sections
            .get(table.sh_link as usize)
            .and_then(|h| data.get(h.sh_offset as usize..(h.sh_offset + h.sh_size) as usize))
            .with_context(|| format!("--just-symbols {path}: bad symbol string table"))?;
        let syms: &[Sym] = data
            .get(table.sh_offset as usize..(table.sh_offset + table.sh_size) as usize)
            .map(bytemuck::cast_slice)
            .with_context(|| format!("--just-symbols {path}: bad symbol table"))?;
        for sym in syms {
            if sym.is_undef() || sym.binding() == STB_LOCAL {
                continue;
            }
            let name = strtab
                .get(sym.st_name as usize..)
                .and_then(|tail| tail.split(|&b| b == 0).next())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            out.push((String::from_utf8_lossy(name).into_owned(), sym.st_value));
        }
    }
    Ok(out)
}

/// Write the `--dependency-file` make rule: the output depends on every
/// input, and every input depends on nothing — the empty rules are what
/// keep `make` from failing when a header, object or library is deleted.
pub fn write_dependency_file(
    path: &std::path::Path,
    output: &std::path::Path,
    dependencies: &[std::path::PathBuf],
) -> Result<()> {
    use std::fmt::Write as _;
    use std::path::Path;
    // Make's escaping: a space or a `#` in a path has to be escaped, and a
    // `$` doubled, or the rule silently means something else.
    let escape = |p: &Path| -> String {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('$', "$$")
            .replace(' ', "\\ ")
            .replace('#', "\\#")
    };
    let mut text = String::with_capacity(64 * (dependencies.len() + 1));
    let _ = write!(text, "{}:", escape(output));
    for dep in dependencies {
        let _ = write!(text, " \\\n  {}", escape(dep));
    }
    text.push('\n');
    for dep in dependencies {
        let _ = write!(text, "\n{}:\n", escape(dep));
    }
    std::fs::write(path, text)
        .with_context(|| format!("writing --dependency-file {}", path.display()))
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
/// resolvable, and it is walked only when the check runs.
pub fn check_shlib_undefined<'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    args: &LinkArgs<'_, '_>,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &resolve::Resolution<'link>,
    retained: &rustc_hash::FxHashSet<&[u8]>,
) -> Result<()> {
    use std::path::{Path, PathBuf};

    // GCC's libc linker script commonly lists the ELF interpreter as an
    // AS_NEEDED input. Positional selection correctly omits a duplicate
    // DT_NEEDED entry, but the interpreter is still in the process-wide
    // lookup scope and satisfies libc's private `_dl_*` imports.
    let interpreter_soname = Path::new(&args.dynamic_linker)
        .file_name()
        .map(|name| name.as_encoded_bytes());
    let is_runtime_provider = |dso: &bald_dynamic::SharedObject| {
        retained.contains(dso.soname.as_bytes())
            || interpreter_soname == Some(dso.soname.as_bytes())
    };

    // What is still unaccounted for after the cheap answers: a name another
    // library on the line defines, or one this link defines itself. Almost
    // every link ends here with nothing left, and then no dependency is
    // opened at all.
    let naked_undefs: rustc_hash::FxHashSet<&[u8]> = resolution
        .strong_dynamic_references
        .iter()
        .filter_map(|&gidx| {
            let global = &resolution.globals[gidx as usize];
            matches!(
                global.def,
                resolve::Definition::WeakUndef | resolve::Definition::DeferredUndef
            )
            .then_some(global.name)
        })
        .collect();
    let mut open: Vec<(&'link [u8], &str)> = Vec::new();
    for dso in dsos {
        if !retained.contains(dso.soname.as_bytes()) {
            continue;
        }
        for &name in &dso.strong_undefs {
            if naked_undefs.contains(name) {
                continue;
            }
            let satisfied = dsos
                .iter()
                .any(|d| is_runtime_provider(d) && d.defs.contains_key(name))
                || resolution
                    .lookup(name)
                    .is_some_and(|g| !matches!(g.def, resolve::Definition::WeakUndef));
            if !satisfied {
                open.push((name, &dso.name));
            }
        }
    }
    if open.is_empty() {
        return Ok(());
    }

    // Something is missing, so the DT_NEEDED chain has to be walked: a
    // library commonly leans on one it names itself rather than one the
    // command line mentions, and those definitions count.
    let mut dirs: Vec<PathBuf> = args.common.lib_dirs.clone();
    if !args.dynamic_linker.is_empty()
        && let Some(parent) = Path::new(&args.dynamic_linker).parent()
    {
        dirs.push(parent.to_path_buf());
    }
    dirs.extend(
        ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
            .iter()
            .map(PathBuf::from),
    );
    let mut seen: rustc_hash::FxHashSet<Vec<u8>> =
        retained.iter().map(|name| name.to_vec()).collect();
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
    for dso in dsos {
        if retained.contains(dso.soname.as_bytes()) {
            enqueue(&mut queue, dso, &dso.name);
        }
    }
    while let Some((name, search, from)) = queue.pop() {
        if open.is_empty() {
            break; // everything accounted for; the rest of the chain is moot
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        let text = String::from_utf8_lossy(&name).into_owned();
        let found = search
            .iter()
            .chain(dirs.iter())
            .map(|dir| dir.join(&text))
            .find(|path| path.exists());
        let Some(path) = found else {
            // ld warns and carries on; whatever it could not rule out is
            // reported below on its own.
            diagnostics.warn(format_args!(
                "{text}, needed by {from}, not found (try -rpath)"
            ));
            continue;
        };
        let Ok(data) = mmap_input(input_context, &path) else {
            continue;
        };
        let name = path.display().to_string();
        let Ok(dep) = bald_dynamic::SharedObject::parse(
            input_context.storage(),
            name.clone(),
            &text,
            data,
            true,
        ) else {
            continue;
        };
        open.retain(|(sym, _)| !dep.defs.contains_key(sym));
        enqueue(&mut queue, &dep, &name);
    }

    if open.is_empty() {
        return Ok(());
    }
    let mut missing: Vec<String> = open
        .iter()
        .map(|(name, from)| {
            format!(
                "{from}: undefined reference to `{}'",
                String::from_utf8_lossy(name)
            )
        })
        .collect();
    missing.sort();
    missing.dedup();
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
    args: &LinkArgs<'_, '_>,
    lazy_symbols: impl Iterator<Item = &'link [bald_input_types::LazySym<'link>]>,
) -> Vec<String> {
    let mut out = args.undefined.clone();
    if args.undefined_glob.is_empty() {
        return out;
    }
    let patterns: Vec<bald_version_script::Pattern> = args
        .undefined_glob
        .iter()
        .map(|p| bald_version_script::Pattern::parse(p))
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
/// Only objects the command line named are consulted. An archive member's
/// request would arrive after the extraction fixpoint has already run, and
/// pulling a library in at that point could extract members that change the
/// fixpoint's own answer — a loop lld guards with a work list and bald does
/// not have; it says so rather than half-obeying.
pub fn dependent_library_inputs<'link>(
    args: &LinkArgs<'_, '_>,
    raw: &[RawInput<'link>],
) -> Result<Vec<Input<'static>>> {
    if !args.dependent_libraries
        || !raw
            .iter()
            .any(|u| matches!(u, RawInput::Object(o) if o.has_deplibs))
    {
        return Ok(Vec::new());
    }
    let mut named: Vec<String> = Vec::new();
    let mut from_member = false;
    for unit in raw {
        let obj = match unit {
            RawInput::Object(obj) if obj.has_deplibs => obj,
            RawInput::Member(m) => {
                // A member's own section table was never parsed here; the
                // summary knows nothing about `.deplibs`. Noting the
                // possibility is cheap and the alternative is silence.
                from_member |= m.name.ends_with(')');
                continue;
            }
            _ => continue,
        };
        for (i, shdr) in obj.sections.iter().enumerate() {
            if shdr.sh_type != bald_elf::SHT_LLVM_DEPENDENT_LIBRARIES {
                continue;
            }
            for name in obj.section_bytes(i)?.split(|&b| b == 0) {
                if name.is_empty() {
                    continue;
                }
                let name = match std::str::from_utf8(name) {
                    Ok(s) => s.to_owned(),
                    Err(_) => {
                        anyhow::bail!("{}: .deplibs holds a non-UTF-8 name", obj.name)
                    }
                };
                if !named.contains(&name) {
                    named.push(name);
                }
            }
        }
    }
    let _ = from_member;
    // A name the command line already carries is not added twice: `-lm`
    // beside an object asking for `m` is one library, in the position the
    // command line gave it.
    let already =
        |name: &str| -> bool {
            args.common.inputs.iter().any(|input| match &input.kind {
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
                InputKind::Lib(name.to_string())
            },
            direct: false,
            as_needed: false,
            weak: false,
            whole_archive: false,
            link_static: args.static_mode,
            binary: false,
            lazy: false,
        })
        .collect())
}

/// Expand the `.deplibs` requests of the objects just read and append them,
/// so the extraction fixpoint and resolution see them as ordinary inputs.
pub fn append_dependent_libraries<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    raw: &mut Vec<RawInput<'link>>,
) -> Result<()> {
    let extra = dependent_library_inputs(args, raw)?;
    if extra.is_empty() {
        return Ok(());
    }
    if args.verbose {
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
    let expanded = input::expand_inputs(
        input_context,
        &extra,
        &args.common.lib_dirs,
        args.static_mode,
    )
    .context("resolving a library an object asked for through .deplibs")?;
    raw.extend(expanded);
    Ok(())
}
