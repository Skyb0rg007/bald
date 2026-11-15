pub mod deferred;
pub mod index_order;
pub mod pending_fat;
pub mod preemption;
pub mod sections;
use anyhow::{Context, Result};
use bald_args_common::{Input, InputKind};
use bald_input::expand_inputs;
use bald_input_load::InputContext;
use bald_input_parse::{parse_object, parse_relocatable_lto_object};
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_link_lto_plugin::OutputKind;
use bald_lto::GeneratedInputs;
use bald_lto_wrap::{redirect_wrapped_references, strengthen_references};
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use std::path::PathBuf;
#[derive(Clone, Copy)]
pub struct LibraryOptions<'a> {
    pub directories: &'a [PathBuf],
    pub link_static: bool,
    pub static_output: bool,
}
#[expect(clippy::type_complexity)]
pub fn integrate_generated<'link>(
    input_context: &InputContext<'link>,
    mut kept: Vec<RawInput<'link>>,
    generated_at: usize,
    generated: GeneratedInputs,
    (output_kind, report): (OutputKind, Option<(&std::path::Path, &ReportNames)>),
    library_options: LibraryOptions<'_>,
    (redirect_wrap, strong, gcc_objects, native_preempted): (
        &[String],
        &FxHashSet<&[u8]>,
        &FxHashSet<PathBuf>,
        Option<&FxHashSet<&[u8]>>,
    ),
) -> Result<Vec<RawInput<'link>>> {
    let GeneratedInputs { objects, libraries, library_paths: extra_paths } = generated;
    let storage = input_context.storage();
    let parse_generated = |(index, path): (usize, &PathBuf)| -> Result<RawInput<'link>> {
        let mut data = bald_input_load::mmap_host_input(input_context, path)
            .with_context(|| format!("reading LTO-generated object {}", path.display()))?;
        if !gcc_objects.contains(path)
            && let Some(rewritten) = redirect_wrapped_references(data, redirect_wrap)
        {
            data = storage.retain(rewritten).as_slice();
        }
        if !strong.is_empty()
            && let Some(rewritten) = strengthen_references(data, |name| strong.contains(name))
        {
            data = storage.retain(rewritten).as_slice();
        }
        if let Some(names) = native_preempted
            && let Some(rewritten) = preemption::rewrite(data, names)
        {
            // Apply policy to bytes before the one generated-object parse.
            data = storage.retain(rewritten).as_slice();
        }
        let name = storage.retain(bald_input_file_name::of_path(path).into_owned()).as_str();
        let object = if output_kind.is_relocatable() {
            parse_relocatable_lto_object(storage, name, data)?
        } else {
            parse_object(storage, name, data)?
        };
        object.symbol_features.mark_lto_generated();
        if let Some((output, names)) = report {
            object.name = storage.retain(names.generated(output, object, index, objects.len())).as_str();
        }
        Ok(RawInput::Object(object))
    };
    let generated: Vec<RawInput<'link>> =
        if bald_performance_policy::lto::PRODUCTION.parse_generated_in_parallel(objects.len()) {
            objects.par_iter().enumerate().map(parse_generated).collect::<Result<_>>()?
        } else {
            objects.iter().enumerate().map(parse_generated).collect::<Result<_>>()?
        };
    kept.splice(generated_at..generated_at, generated);
    input_context.forget_dependencies(&objects);
    if !libraries.is_empty() && !output_kind.is_relocatable() {
        let mut library_dirs = library_options.directories.to_vec();
        library_dirs.extend(extra_paths);
        let inputs = libraries
            .iter()
            .map(|library| Input {
                weak: false,
                kind: InputKind::Lib(library.trim_start_matches("-l").to_string()),
                direct: false,
                script_applied: false,
                as_needed: true,
                copy_needed: false,
                whole_archive: false,
                link_static: library_options.link_static,
                binary: false,
                lazy: false,
                group: 0,
            })
            .collect::<Vec<_>>();
        let added = expand_inputs(input_context, &inputs, &library_dirs, library_options.static_output, &mut kept)?;
        kept.extend(added);
    }
    Ok(kept)
}

/// ThinLTO reports identify the source module, rather than the backend tempfile.
#[derive(Default)]
pub struct ReportNames {
    modules: Vec<String>,
    definitions: rustc_hash::FxHashMap<Vec<u8>, usize>,
    full: bool,
}
impl ReportNames {
    pub fn capture(raw: &[RawInput<'_>], lld: bool) -> Self {
        let mut names = Self::default();
        for unit in raw {
            let RawInput::Lto(unit) = unit else {
                continue;
            };
            if !bald_llvm_irsymtab::bitstream::is_thin(unit.data).unwrap_or(false) {
                names.full = true;
                continue;
            }
            let module = bald_link_lto_plugin::module_name(unit.name, unit.archive_name_len, unit.archive_offset, lld);
            let module = module.rsplit(['/', '\\']).next().unwrap_or(&module).to_owned();
            let index = names.modules.len();
            names.modules.push(module);
            for symbol in unit.syms.into_iter().flatten() {
                let name = match symbol {
                    bald_input_types::LazySym::Def(name)
                    | bald_input_types::LazySym::StrongDef(name)
                    | bald_input_types::LazySym::Common(name) => name,
                    bald_input_types::LazySym::StrongUndef(_) | bald_input_types::LazySym::WeakUndef(_) => continue,
                };
                names.definitions.entry(name.to_vec()).or_insert(index);
            }
        }
        names
    }
    fn generated(
        &self,
        output: &std::path::Path,
        object: &bald_input_types::ObjectFile<'_>,
        index: usize,
        count: usize,
    ) -> String {
        let module = object.symbols[object.first_global..]
            .iter()
            .filter(|symbol| !symbol.is_undef())
            .filter_map(|symbol| self.definitions.get(object.sym_name(symbol)).copied())
            .min()
            .or_else(|| (!self.full && self.modules.len() == count).then_some(index));
        if let Some(module) = module {
            format!(
                "{}.lto.{}{}",
                output.display(),
                self.modules[module],
                if self.modules[module].ends_with(')') { ".o" } else { "" }
            )
        } else if self.full || count == 1 {
            format!("{}.lto.o", output.display())
        } else {
            format!("{}.lto.{index}.o", output.display())
        }
    }
}

/// Version validation observes prevailing IR even after its code disappears.
pub fn version_definitions<'link>(
    storage: &'link LinkStorage,
    prevailing: Option<&FxHashSet<Vec<u8>>>,
    enabled: bool,
) -> Vec<&'link [u8]> {
    if !enabled {
        return Vec::new();
    }
    prevailing.into_iter().flatten().map(|name| storage.retain(name.clone()).as_slice()).collect()
}

/// Archive selection must not erase known lazy definitions from version validation.
pub fn lazy_version_definitions<'link>(raw: &[RawInput<'link>], enabled: bool) -> Vec<&'link [u8]> {
    if !enabled {
        return Vec::new();
    }
    // Preserve a native default's spelling before LTO suppresses its body.
    // LLD's merged symbol keeps that spelling when an IR definition wins.
    let defaults = raw
        .iter()
        .filter_map(|unit| match unit {
            RawInput::Object(object) if object.versioned_globals => Some(*object),
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        })
        .flat_map(|object| {
            (object.first_global..object.symbols.len()).filter_map(move |index| {
                let symbol = &object.symbols[index];
                let name = object.global_name(index);
                (symbol.st_shndx != bald_elf_types::SHN_UNDEF && name.windows(2).any(|p| p == b"@@")).then_some(name)
            })
        });
    defaults
        .chain(
            raw.iter()
                .filter_map(|unit| match unit {
                    RawInput::Lto(unit) if unit.lazy => unit.syms,
                    RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) | RawInput::Lto(_) => None,
                })
                .flatten()
                .filter_map(|symbol| match symbol {
                    bald_input_types::LazySym::Def(name)
                    | bald_input_types::LazySym::StrongDef(name)
                    | bald_input_types::LazySym::Common(name) => Some(*name),
                    bald_input_types::LazySym::StrongUndef(_) | bald_input_types::LazySym::WeakUndef(_) => None,
                }),
        )
        .collect()
}
