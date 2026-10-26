//! Archive selection observes providers, symbol facts and directives, not code.
use bald_coff::CoffObject;
use bald_coff_archive::Member;
use bald_pe_driver_lto::lto::Lto;
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use bald_relink_reuse::Key;
use std::path::PathBuf;

fn object(key: &mut Key, object: &CoffObject<'_>) {
    key.word(object.header.machine as u64);
    for (index, symbol) in object.symbols.iter().enumerate() {
        if !matches!(symbol.storage_class, 2 | 105) {
            continue;
        }
        key.bytes(object.symbol_name(symbol));
        key.word(symbol.storage_class as u64);
        key.word(symbol.sym_type as u64);
        key.word(u64::from(symbol.section_number > 0));
        key.word(u64::from(symbol.section_number == -1));
        key.word(u64::from(symbol.common_size().is_some()));
        key.word(u64::from(symbol.section_number == 0));
        let fallback =
            object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index));
        key.word(u64::from(fallback.is_some()));
        if let Some(fallback) = fallback {
            // Unselected members may contain an out-of-range weak auxiliary
            // target. Selection ignores that target; proving it must do so too.
            let target = object.symbols.get(fallback.index());
            key.word(u64::from(target.is_some()));
            if let Some(target) = target {
                key.bytes(object.symbol_name(target));
            }
            if let Some(aux) = object.first_aux_record(index) {
                key.bytes(aux);
            }
        }
    }
    for (directive, argument) in object.directives() {
        key.bytes(directive);
        key.word(u64::from(argument.is_some()));
        if let Some(argument) = argument {
            key.bytes(argument);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the current archive graph and materializer prove selection"
)]
pub fn inputs(
    key: &mut Key,
    paths: &[PathBuf],
    datas: &[&[u8]],
    eager: &[ParsedCoff<'_>],
    lazy: &[bool],
    cache: &ExtractionCache<'_>,
    lto: &mut Lto<'_, '_>,
    locations: &[Vec<u64>],
) -> Option<()> {
    let ordinal = |(input, offset): (usize, u64)| -> Option<(usize, usize)> {
        Some((input, locations.get(input)?.binary_search(&offset).ok()?))
    };
    let mut providers: Vec<_> = cache
        .names
        .iter()
        .filter_map(|(id, name)| {
            cache
                .definers
                .get(id)
                .copied()
                .flatten()
                .map(|loc| (name, loc))
        })
        .collect();
    providers.sort_by_key(|&(name, _)| name);
    key.word(providers.len() as u64);
    for (name, location) in providers {
        let (input, member) = ordinal(location)?;
        key.bytes(name);
        key.word(input as u64);
        key.word(member as u64);
    }
    for (index, (path, data)) in paths.iter().zip(datas).enumerate() {
        key.bytes(path.as_os_str().as_encoded_bytes());
        if let Some(archive) = cache.archives.get(&index) {
            key.word(archive.members.len() as u64);
            for (member_index, (offset, member)) in archive.members.iter().enumerate() {
                key.bytes(archive.names.get(member_index)?.as_bytes());
                match member {
                    Member::Coff(data) => {
                        key.word(0);
                        if bald_coff::is_coff(data) {
                            object(key, &CoffObject::parse(String::new(), data).ok()?);
                        } else {
                            key.bytes(data);
                        } // bitcode must run current compiler rounds
                    }
                    Member::Thin(name) => {
                        key.word(1);
                        key.bytes(name.as_os_str().as_encoded_bytes());
                        let data = lto
                            .load_thin(&super::thin_path(paths, (index, *offset), name)?)
                            .ok()?;
                        if bald_coff::is_coff(data) {
                            object(key, &CoffObject::parse(String::new(), data).ok()?);
                        } else {
                            key.bytes(data);
                        }
                    }
                    Member::Import(data) => {
                        key.word(2);
                        key.bytes(data);
                    }
                    Member::Meta => {
                        key.word(3);
                    }
                }
            }
        } else if !bald_coff::is_coff(data) || lazy.get(index).copied().unwrap_or(false) {
            key.bytes(data);
        }
    }
    key.word(eager.len() as u64);
    for input in eager {
        key.bytes(input.name.as_bytes());
        object(key, input);
    }
    Some(())
}
