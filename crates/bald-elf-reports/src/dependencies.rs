//! mold's `--print-dependencies`: for every input section, the files whose
//! definitions its relocations use, in mold's tab-separated format so the
//! scripts written against mold's output read bald's too.

use std::io::Write;

use anyhow::Result;
use bald_elf_types::{SHF_MERGE, STB_WEAK};
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

const HEADER: &str = "\
# This is an output of the mold linker's --print-dependencies option.
#
# Each line consists of 4 fields, <section1>, <section2>, <symbol-type> and
# <symbol>, separated by tab characters. It indicates that <section1> depends
# on <section2> to use <symbol>. <symbol-type> is either \"u\" or \"w\" for
# regular undefined or weak undefined, respectively.
#
# If you want to obtain dependency information per function granularity,
# compile source files with the -ffunction-sections compiler flag.
";

/// Where a symbol a file needs lives, as mold names it.
enum Provider {
    Section(FileId, usize),
    File(FileId),
    /// mold allocates COMMON symbols in a `.common` section of their file.
    Common(FileId),
    Dso(usize),
    Internal,
}

pub struct DependencyInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub resolution: &'a Resolution<'link>,
    /// The sections COMDAT selection dropped, which mold leaves out;
    /// sections garbage collection dropped are still listed.
    pub comdat_discarded: &'a [Option<Vec<bool>>],
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
}

/// Runs only when the option is given, after resolution; an ordinary link
/// never reaches it.
pub fn print_dependencies(inputs: DependencyInputs<'_, '_>) -> Result<()> {
    let DependencyInputs {
        files,
        dsos,
        resolution,
        comdat_discarded,
        diagnostics,
    } = inputs;
    let owners = Owners::new(files, resolution);
    let file_names: Vec<String> = files.iter().map(|object| clean_path(object.name)).collect();
    let dso_names: Vec<String> = dsos.iter().map(|dso| clean_path(&dso.name)).collect();
    let section_name = |file: usize, section: usize| {
        let object = files[file];
        String::from_utf8_lossy(object.section_name(&object.sections[section])).into_owned()
    };
    let describe = |provider: &Provider| -> String {
        match *provider {
            Provider::Section(file, section) => format!(
                "{}:({})",
                file_names[file.index()],
                section_name(file.index(), section)
            ),
            Provider::File(file) => file_names[file.index()].clone(),
            Provider::Common(file) => format!("{}:(.common)", file_names[file.index()]),
            Provider::Dso(dso) => dso_names[dso].clone(),
            Provider::Internal => "<internal>".to_string(),
        }
    };
    // mold lists the needs of only the libraries it keeps: an `--as-needed`
    // one nothing binds to is dropped, although it may still provide.
    let mut live_dsos: Vec<bool> = dsos.iter().map(|dso| !dso.as_needed).collect();
    for global in &resolution.globals {
        if let Definition::Dynamic { source, .. } = global.def
            && let Some(live) = source.dso().and_then(|dso| live_dsos.get_mut(dso.index()))
        {
            *live = true;
        }
    }
    let symbol = |name: &[u8]| diagnostics.symbol(name).into_owned();
    // The files' lines are formatted in parallel, each into its own buffer,
    // and written in file order: a big link prints hundreds of megabytes.
    let file_lines = |file_index: usize| -> Result<Vec<u8>> {
        let object = files[file_index];
        let file = FileId::from_usize_unchecked(file_index);
        let globals = &resolution.file_globals[file_index];
        let dropped = comdat_discarded.get(file_index).and_then(Option::as_ref);
        let mut out = Vec::new();
        let mut seen = FxHashSet::default();
        for section in 0..object.sections.len() {
            if dropped.is_some_and(|dropped| dropped.get(section).copied().unwrap_or(false)) {
                continue;
            }
            seen.clear();
            for relocation in object.relas_for(section)? {
                let index = relocation.sym() as usize;
                if relocation.rtype() == 0 || index < object.first_global {
                    continue;
                }
                let (Some(symbol_entry), Some(&global)) = (
                    object.symbols.get(index),
                    globals.get(index - object.first_global),
                ) else {
                    continue;
                };
                if !symbol_entry.is_undef() || !seen.insert(global) {
                    continue;
                }
                let Some(provider) = owners.provider(global, dsos) else {
                    continue;
                };
                if matches!(provider, Provider::Section(owner, _) | Provider::File(owner) | Provider::Common(owner)
                    if owner == file)
                {
                    continue;
                }
                writeln!(
                    out,
                    "{}:({})\t{}\t{}\t{}",
                    file_names[file_index],
                    section_name(file_index, section),
                    describe(&provider),
                    kind(symbol_entry.binding()),
                    symbol(resolution.globals[global.index()].name),
                )?;
            }
        }
        Ok(out)
    };
    let lines = (0..files.len())
        .into_par_iter()
        .map(file_lines)
        .collect::<Result<Vec<_>>>()?;
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    out.write_all(HEADER.as_bytes())?;
    for lines in lines {
        out.write_all(&lines)?;
    }

    for (dso_index, dso) in dsos.iter().enumerate() {
        if !live_dsos[dso_index] {
            continue;
        }
        for reference in &dso.refs {
            let weak = match reference.kind {
                bald_dynamic::DsoRefKind::Strong => false,
                bald_dynamic::DsoRefKind::Weak => true,
                bald_dynamic::DsoRefKind::Needed => continue,
            };
            // A versioned reference binds only to a library's versioned
            // definition, as in mold; any other one to whatever resolution
            // chose, or — when no object mentions the name — to a library.
            let from_library = || {
                dsos.iter()
                    .position(|other| other.defs.contains_key(reference.name))
                    .map(Provider::Dso)
            };
            let provider = match resolution.lookup_idx(reference.name) {
                _ if reference.versioned => from_library(),
                Some(global) => owners.provider(global, dsos),
                None => from_library(),
            };
            let Some(provider) = provider else { continue };
            if matches!(provider, Provider::Dso(owner) if owner == dso_index) {
                continue;
            }
            writeln!(
                out,
                "{}\t{}\t{}\t{}",
                dso_names[dso_index],
                describe(&provider),
                if weak { 'w' } else { 'u' },
                symbol(reference.name),
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

/// mold prints paths lexically normalized: `a/./b/../c` as `a/c`.
fn clean_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if absolute => {}
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    match (absolute, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

fn kind(binding: u8) -> char {
    if binding == STB_WEAK { 'w' } else { 'u' }
}

/// The owners resolution does not record: which file's COMMON won, and which
/// file mold would say "claims" a name nothing defines — the first object
/// that references it, which then provides it to every later one.
struct Owners<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    commons: FxHashMap<GlobalId, (FileId, u64)>,
    claims: FxHashMap<GlobalId, FileId>,
}

impl<'a, 'link> Owners<'a, 'link> {
    fn new(files: &'a [FileRef<'link>], resolution: &'a Resolution<'link>) -> Self {
        let mut commons = FxHashMap::default();
        let mut claims = FxHashMap::default();
        for (file_index, object) in files.iter().enumerate() {
            let file = FileId::from_usize_unchecked(file_index);
            let globals = &resolution.file_globals[file_index];
            for (offset, &global) in globals.iter().enumerate() {
                let Some(symbol) = object.symbols.get(object.first_global + offset) else {
                    continue;
                };
                match resolution.globals[global.index()].def {
                    // The largest tentative definition is the one allocated.
                    Definition::Common { .. } if symbol.is_common() => {
                        let entry = commons.entry(global).or_insert((file, symbol.st_size));
                        if symbol.st_size > entry.1 {
                            *entry = (file, symbol.st_size);
                        }
                    }
                    Definition::WeakUndef | Definition::DeferredUndef if symbol.is_undef() => {
                        claims.entry(global).or_insert(file);
                    }
                    Definition::Dynamic { source, .. }
                        if source.dso().is_none() && symbol.is_undef() =>
                    {
                        claims.entry(global).or_insert(file);
                    }
                    Definition::Section(_)
                    | Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => {}
                }
            }
        }
        Self {
            files,
            resolution,
            commons,
            claims,
        }
    }

    fn provider(
        &self,
        global: GlobalId,
        dsos: &[bald_dynamic::SharedObject<'_>],
    ) -> Option<Provider> {
        Some(match self.resolution.globals[global.index()].def {
            Definition::Section(symbol) => {
                let object = self.files[symbol.file.index()];
                // A mergeable string or constant has no section of its own
                // once merged; mold names the file.
                match object.sym_real_section(symbol.sym.index()) {
                    Some(section)
                        if object
                            .sections
                            .get(section.index())
                            .is_some_and(|shdr| shdr.sh_flags & SHF_MERGE == 0) =>
                    {
                        Provider::Section(symbol.file, section.index())
                    }
                    _ => Provider::File(symbol.file),
                }
            }
            Definition::Common { .. } => Provider::Common(self.commons.get(&global)?.0),
            Definition::DiscardedCommon { .. } => return None,
            Definition::Dynamic { source, .. } => match source.dso() {
                Some(dso) if dso.index() < dsos.len() => Provider::Dso(dso.index()),
                _ => Provider::File(*self.claims.get(&global)?),
            },
            Definition::WeakUndef | Definition::DeferredUndef => {
                Provider::File(*self.claims.get(&global)?)
            }
            Definition::LinkerDefined | Definition::Absolute { .. } => Provider::Internal,
        })
    }
}
