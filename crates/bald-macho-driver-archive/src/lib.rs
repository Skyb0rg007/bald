use anyhow::Result;
use bald_archive_extract as archive_extract;
use bald_input_archive as archive;
use bald_input_load::InputContext;
use bald_input_storage::par_collect_ok;
use bald_macho_input as macho_input;
use bald_macho_load_types::{ArchiveMember, ArchiveName, LoadedInput};
use bald_macho_names::diagnostic_symbol;
use rayon::prelude::*;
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
        // link. Archive selection only needs the views for this scope, so do
        // not allocate an owned byte vector for every symbol table entry.
        // symbol -> index of the first member defining it. A common symbol
        // counts: it satisfies a reference just as a section definition does.
        // Every member's names are gathered (and a lazy member's hashed) in
        // parallel, then inserted in member order so the first definer still
        // wins. The serial fixpoint below takes each pulled member's summary.
        let mut member_symbols: Vec<Option<bald_archive_providers::Symbols<ArchiveName<'_>>>> =
            members
                .par_iter()
                .map(|member| Some(member.symbols()))
                .collect();
        let mut defines: rustc_hash::FxHashMap<ArchiveName<'_>, usize> =
            rustc_hash::FxHashMap::with_capacity_and_hasher(
                member_symbols
                    .iter()
                    .flatten()
                    .map(|symbols| symbols.defined.len())
                    .sum(),
                Default::default(),
            );
        for (i, symbols) in member_symbols.iter().enumerate() {
            for &name in symbols.iter().flat_map(|symbols| &symbols.defined) {
                defines.entry(name).or_insert(i);
            }
        }

        let mut eager = bald_archive_providers::Symbols::default();
        eager
            .undefined
            .extend(link_roots.iter().copied().map(ArchiveName::new));
        let object_symbols: Vec<_> = objects
            .par_iter()
            .map(bald_macho_load_types::macho_archive_symbols)
            .collect();
        for symbols in object_symbols {
            eager.defined.extend(symbols.defined);
            eager.undefined.extend(symbols.undefined);
        }

        let mut defined = rustc_hash::FxHashSet::with_capacity_and_hasher(
            eager.defined.len(),
            Default::default(),
        );
        defined.extend(eager.defined);
        archive_extract::extract(defined, eager.undefined, &defines, |i, reason| {
            if why_load {
                println!(
                    "'{}' caused load of {}",
                    diagnostic_symbol(reason.bytes, demangle),
                    members[i].name()
                );
            }
            member_symbols[i].take().ok_or_else(|| {
                anyhow::anyhow!("archive member {} extracted twice", members[i].name())
            })
        })?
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
    if bitcode.is_empty()
        && !whole_archive
        && !objc_load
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
