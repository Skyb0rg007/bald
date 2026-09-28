use anyhow::Result;
use bald_archive_extract as archive_extract;
use bald_input_archive as archive;
use bald_input_load::InputContext;
use bald_input_storage::par_collect_ok;
use bald_macho_input as macho_input;
use bald_macho_load_types::{ArchiveMember, ArchiveName, LoadedInput};
use bald_macho_names::diagnostic_symbol;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

pub fn extract_archive_members<'link>(
    objects: &mut Vec<macho_input::MachoObject<'link>>,
    members: Vec<ArchiveMember<'link>>,
    why_load: bool,
    demangle: bool,
    link_roots: &[&[u8]],
) -> Result<Vec<ArchiveMember<'link>>> {
    if members.is_empty() {
        return Ok(members);
    }
    let pulled = {
        // Every name below is a view into an input mapping retained for the
        // link, so selection allocates no owned byte vector per name.
        let member_symbols: Vec<bald_archive_providers::Symbols<ArchiveName<'_>>> =
            members.par_iter().map(ArchiveMember::symbols).collect();
        // Only a name some member defines can select one, so only those get
        // dense IDs, in first-definition order; a common symbol counts, as it
        // satisfies a reference just as a section definition does. Each ID's
        // definer is the first member defining it.
        let definitions = member_symbols
            .iter()
            .map(|symbols| symbols.defined.len())
            .sum();
        let mut ids: FxHashMap<ArchiveName<'_>, usize> =
            FxHashMap::with_capacity_and_hasher(definitions, Default::default());
        let mut names = Vec::with_capacity(definitions);
        let mut definers = Vec::with_capacity(definitions);
        let member_defined: Vec<Vec<usize>> = (member_symbols.iter().enumerate())
            .map(|(member, symbols)| {
                (symbols.defined.iter())
                    .map(|&name| {
                        *ids.entry(name).or_insert_with(|| {
                            names.push(name);
                            definers.push(member);
                            names.len() - 1
                        })
                    })
                    .collect()
            })
            .collect();
        // Every other reference is looked up in parallel. A name with no ID
        // could never select a member, and dropping it from the queue keeps
        // the relative order of the rest, so the selection is unchanged.
        let id_of = |name: &ArchiveName<'_>| ids.get(name).copied();
        let mut member_ids: Vec<Option<bald_archive_providers::Symbols<usize>>> = member_symbols
            .par_iter()
            .zip(member_defined)
            .map(|(symbols, defined)| {
                Some(bald_archive_providers::Symbols {
                    defined,
                    undefined: symbols.undefined.iter().filter_map(id_of).collect(),
                })
            })
            .collect();
        let object_ids: Vec<(Vec<usize>, Vec<usize>)> = objects
            .par_iter()
            .map(|object| {
                let symbols = bald_macho_load_types::macho_archive_symbols(object);
                (
                    symbols.defined.iter().filter_map(id_of).collect(),
                    symbols.undefined.iter().filter_map(id_of).collect(),
                )
            })
            .collect();
        let roots: Vec<usize> = (link_roots.iter())
            .filter_map(|&root| id_of(&ArchiveName::new(root)))
            .chain(
                object_ids
                    .iter()
                    .flat_map(|(_, undefined)| undefined.iter().copied()),
            )
            .collect();
        archive_extract::extract_ids_lookup(
            names.len(),
            object_ids
                .iter()
                .flat_map(|(defined, _)| defined.iter().copied()),
            roots,
            |id| definers.get(id).copied(),
            |member, &id| {
                if why_load {
                    println!(
                        "'{}' caused load of {}",
                        diagnostic_symbol(names[id].bytes, demangle),
                        members[member].name()
                    );
                }
                member_ids[member].take().ok_or_else(|| {
                    anyhow::anyhow!("archive member {} extracted twice", members[member].name())
                })
            },
        )?
    };
    // Materialize selected members in parallel, retaining archive order.
    let mut selected = Vec::new();
    let mut remaining = Vec::new();
    for (i, member) in members.into_iter().enumerate() {
        if pulled.contains(&i) {
            selected.push(member);
        } else {
            remaining.push(member);
        }
    }
    if selected
        .iter()
        .all(|member| matches!(member, ArchiveMember::Parsed(_)))
    {
        for member in selected {
            objects.push(member.materialize()?);
        }
    } else {
        objects.extend(par_collect_ok(
            selected.into_par_iter().map(ArchiveMember::materialize),
        )?);
    }
    Ok(remaining)
}

pub fn load_archive<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    data: &'link [u8],
    whole_archive: bool,
    objc_load: bool,
) -> Result<LoadedInput<'link>> {
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    let name = input_context
        .storage()
        .retain(path.display().to_string())
        .as_str();
    let members = archive::parse_archive(input_context, name, data, thin)?;
    let (bitcode, macho): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|member| bald_llvm_lto::is_bitcode(member.data));
    let bitcode: Vec<(String, &'link [u8])> = bitcode
        .into_iter()
        .map(|member| (member.name.to_string(), member.data))
        .collect();
    // A Rust rlib is a crate on the dependency graph, and a link needs
    // nearly all of its codegen units (96% of 25,000 members in Bald's debug
    // link), so scanning its members' symbols before parsing the selected
    // ones parses them twice. Parse it outright.
    let rlib = path
        .extension()
        .is_some_and(|extension| extension == "rlib");
    if bitcode.is_empty()
        && !whole_archive
        && !objc_load
        && !rlib
        && bald_performance_policy::macho::PRODUCTION.lazy_archive_symbols(macho.len())
    {
        return Ok(LoadedInput::Archive(par_collect_ok(
            macho
                .into_par_iter()
                .map(|member| ArchiveMember::scan(member.name.to_string(), member.data)),
        )?));
    }
    let parsed = par_collect_ok(macho.into_par_iter().map(|member| {
        macho_input::parse_bytes(member.name.to_string(), member.data)
            .map_err(bald_error::Error::into_anyhow)
    }))?;

    if !bitcode.is_empty() {
        return Ok(LoadedInput::ArchiveBitcode(parsed, bitcode, whole_archive));
    }
    if whole_archive {
        return Ok(LoadedInput::WholeArchive(parsed));
    }
    if objc_load {
        let (objc, rest) = parsed.into_iter().partition(|object| {
            object.sections.iter().any(|section| {
                section.sectname.starts_with("__objc_") || section.sectname == "__cfstring"
            })
        });
        return Ok(LoadedInput::ObjcArchive(objc, rest));
    }
    Ok(LoadedInput::Archive(
        parsed.into_iter().map(ArchiveMember::Parsed).collect(),
    ))
}
