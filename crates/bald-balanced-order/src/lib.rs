//! Build compression and startup utility graphs for input-section ordering.
use anyhow::{Result, ensure};
use bald_balanced_order_types::{BalancedOrder, Compression};
use bald_elf::{SHF_ALLOC, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHT_PROGBITS, STT_SECTION};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::Placement;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

pub struct Input<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub placements: &'a [&'link mut [Placement]],
    pub outsecs: &'a [OutputSection],
    pub options: &'a BalancedOrder,
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
}

struct Node {
    section: InputSectionId,
    code: bool,
    size: u64,
    utilities: Vec<u32>,
    timestamp: Option<usize>,
}

fn root(name: &[u8]) -> &[u8] {
    let name = name.strip_suffix(b".Tgm").unwrap_or(name);
    let name = name
        .windows(6)
        .rposition(|s| s == b".llvm.")
        .map_or(name, |p| &name[..p]);
    name.windows(8)
        .rposition(|s| s == b".__uniq.")
        .map_or(name, |p| &name[..p])
}

fn profile_name(name: &[u8]) -> &[u8] {
    let name = name
        .iter()
        .position(|&c| c == b';')
        .or_else(|| name.iter().position(|&c| c == b':'))
        .map_or(name, |p| &name[p + 1..]);
    root(name)
}

fn utility(next: &mut u32) -> Result<u32> {
    *next = next
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("too many section-ordering utilities"))?;
    Ok(*next)
}

pub fn order(input: Input<'_, '_>) -> Result<Vec<InputSectionId>> {
    let mut nodes = Vec::<Node>::new();
    let mut sections = FxHashMap::default();
    let mut names = FxHashMap::<Vec<u8>, Vec<usize>>::default();
    for (fi, file) in input.files.iter().enumerate() {
        for (si, symbol) in file.symbols.iter().enumerate() {
            if symbol.sym_type() == STT_SECTION || file.sym_name(symbol).is_empty() {
                continue;
            }
            if si >= file.first_global {
                let global = input.resolution.file_globals[fi][si - file.first_global];
                if !matches!(input.resolution.globals[global.index()].def, Definition::Section(origin)
                    if origin == InputSymbolId::new(bald_input_types::FileId::from_usize_unchecked(fi), bald_input_types::SymbolId::from_usize_unchecked(si)))
                {
                    continue;
                }
            }
            let Some(section) = file.sym_real_section(si) else {
                continue;
            };
            let id = InputSectionId::from_usize_unchecked(fi, section.index());
            let header = &file.sections[section.index()];
            let Some(out) = input.placements[fi][section.index()]
                .out_sec
                .output_section()
            else {
                continue;
            };
            if header.sh_type != SHT_PROGBITS
                || header.sh_flags & SHF_ALLOC == 0
                || header.sh_flags & (SHF_MERGE | SHF_LINK_ORDER) != 0
                || header.sh_size == 0
                || matches!(
                    input.outsecs[out.index()].name.as_ref(),
                    b".init" | b".fini" | b".ctors" | b".dtors" | b".eh_frame"
                )
            {
                continue;
            }
            let index = *sections.entry(id).or_insert_with(|| {
                let index = nodes.len();
                nodes.push(Node {
                    section: id,
                    code: header.sh_flags & SHF_EXECINSTR != 0,
                    size: header.sh_size,
                    utilities: Vec::new(),
                    timestamp: None,
                });
                index
            });
            names
                .entry(root(file.sym_name(symbol)).to_vec())
                .or_default()
                .push(index);
        }
    }
    for indices in names.values_mut() {
        indices.sort_unstable();
        indices.dedup();
    }
    let mut next_utility = 0;
    if input.options.startup {
        for trace in input.options.traces.as_deref().unwrap_or_default() {
            let mut first = FxHashMap::default();
            let (mut size, mut cutoff_size, mut cutoff_time) = (0u64, 1u64, 1usize);
            for (timestamp, name) in trace.iter().enumerate() {
                let Some(indices) = names.get(profile_name(name)) else {
                    continue;
                };
                let Some(&representative) = indices.iter().find(|&&i| nodes[i].code) else {
                    continue;
                };
                size = size.saturating_add(nodes[representative].size);
                if timestamp >= cutoff_time || size >= cutoff_size {
                    utility(&mut next_utility)?;
                    cutoff_size = size.saturating_mul(2);
                    cutoff_time = cutoff_time.saturating_mul(2);
                }
                for &index in indices {
                    if !nodes[index].code {
                        continue;
                    }
                    nodes[index].timestamp = Some(
                        nodes[index]
                            .timestamp
                            .map_or(timestamp, |old| old.min(timestamp)),
                    );
                    first.entry(index).or_insert(next_utility);
                }
            }
            for (index, first) in first {
                nodes[index].utilities.extend(first..=next_utility);
            }
            utility(&mut next_utility)?;
        }
    }
    let mut startup: Vec<_> = (0..nodes.len())
        .filter(|&i| nodes[i].timestamp.is_some())
        .collect();
    startup.sort_by_key(|&i| (nodes[i].timestamp, i));
    if input.options.startup && startup.is_empty() {
        input
            .diagnostics
            .warn(format_args!("temporal profile matches no live functions"));
    }
    let compression = input.options.compression;
    let functions: Vec<_> = (0..nodes.len())
        .filter(|&i| {
            nodes[i].timestamp.is_none()
                && nodes[i].code
                && matches!(compression, Compression::Function | Compression::Both)
        })
        .collect();
    let data: Vec<_> = (0..nodes.len())
        .filter(|&i| !nodes[i].code && matches!(compression, Compression::Data | Compression::Both))
        .collect();
    if input.options.startup_compression {
        compression_utilities(input.files, &mut nodes, &startup, &mut next_utility)?;
    }
    compression_utilities(input.files, &mut nodes, &functions, &mut next_utility)?;
    compression_utilities(input.files, &mut nodes, &data, &mut next_utility)?;
    if input.options.verbose {
        eprintln!(
            "bald: balanced section ordering: {} startup, {} function-compression, {} data-compression sections; {} utilities",
            startup.len(),
            functions.len(),
            data.len(),
            next_utility
        );
    }
    let mut result = Vec::new();
    for group in [&startup, &functions, &data] {
        let utilities: Vec<_> = group
            .iter()
            .map(|&i| {
                let mut list = std::mem::take(&mut nodes[i].utilities);
                list.sort_unstable();
                list.dedup();
                list
            })
            .collect();
        result.extend(
            bald_balanced_partition::order(&utilities)
                .into_iter()
                .map(|i| nodes[group[i]].section),
        );
    }
    Ok(result)
}

fn compression_utilities(
    files: &[FileRef],
    nodes: &mut [Node],
    group: &[usize],
    next: &mut u32,
) -> Result<()> {
    if group.is_empty() {
        return Ok(());
    }
    ensure!(
        group.len() <= u32::MAX as usize,
        "too many compression sections"
    );
    let mut frequencies = FxHashMap::<u32, (usize, Option<u32>)>::default();
    let mut hashes = Vec::with_capacity(group.len());
    for &index in group {
        let id = nodes[index].section;
        let bytes = files[id.file().index()].section_bytes(id.section().index())?;
        let mut values: Vec<_> = bytes
            .windows(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        values.extend(
            bytes[bytes.len().saturating_sub(3)..]
                .iter()
                .map(|&b| u32::from(b)),
        );
        values.sort_unstable();
        values.dedup();
        for &hash in &values {
            frequencies.entry(hash).or_default().0 += 1;
        }
        hashes.push(values);
    }
    for (&index, hashes) in group.iter().zip(hashes) {
        for hash in hashes {
            let (count, assigned) = frequencies.get_mut(&hash).unwrap();
            if *count <= 1 || *count > group.len() / 2 {
                continue;
            }
            let id = match *assigned {
                Some(id) => id,
                None => {
                    let id = utility(next)?;
                    *assigned = Some(id);
                    id
                }
            };
            nodes[index].utilities.push(id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::profile_name;

    #[test]
    fn profile_prefix_and_compiler_suffixes() {
        assert_eq!(profile_name(b"C:\\src\\file.cc;foo.llvm.123"), b"foo");
        assert_eq!(profile_name(b"file.cc:foo.__uniq.456"), b"foo");
        assert_eq!(profile_name(b"foo.Tgm"), b"foo");
    }
}
