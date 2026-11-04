//! Exact relabeling of sealed, unchanged CTF type graphs.
#![forbid(unsafe_code)]

mod patch;
mod wire;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use bald_ctf_read::ReadUsage;
use bald_ctf_types::{Container, Endian, Kind, Limits};
use bald_ctf_validate::Usage;

/// Already decoded source metadata. No graph is decoded again to record a proof.
pub struct Source<'a> {
    pub key: &'a str,
    pub ctf: &'a [u8],
    pub elf_strings: &'a [u8],
    pub container: &'a Container,
    pub read_usage: ReadUsage,
    pub metadata_name_bytes: usize,
    pub symbol_count: usize,
}

/// Raw metadata from an object admitted by the ordinary incremental proof.
/// Its symbol table and ELF model must retain that proof's unchanged context.
pub struct Changed<'a> {
    pub key: &'a str,
    pub ctf: Option<&'a [u8]>,
    pub elf_strings: &'a [u8],
}

pub enum Outcome {
    Unchanged,
    Bytes(Vec<u8>),
}

struct SourcePlan {
    key: Vec<u8>,
    ctf: Vec<u8>,
    context: Vec<u8>,
    labels: Vec<(usize, Vec<u8>)>,
}

/// Owned cold proof facts; merging may consume the original decoded containers.
pub struct Prepared {
    sources: Vec<SourcePlan>,
    owners: BTreeMap<Vec<u8>, usize>,
    forbidden: BTreeSet<Vec<u8>>,
    bounds: [usize; 5],
    limits: Limits,
}

fn counts(usage: Usage) -> [usize; 5] {
    [usage.bytes, usage.strings, usage.types, usage.references, usage.dictionaries]
}

fn add(sum: &mut [usize; 5], values: [usize; 5]) -> Result<()> {
    for (total, value) in sum.iter_mut().zip(values) {
        *total = total.checked_add(value).context("CTF proof usage overflow")?;
    }
    Ok(())
}

fn maximize(target: &mut [usize; 5], values: [usize; 5]) {
    for (bound, value) in target.iter_mut().zip(values) {
        *bound = (*bound).max(value);
    }
}

fn note(uses: &mut BTreeMap<Vec<u8>, Option<usize>>, name: &[u8], owner: Option<usize>) {
    if !name.is_empty() {
        uses.entry(name.to_vec())
            .and_modify(|old| {
                if *old != owner {
                    *old = None;
                }
            })
            .or_insert(owner);
    }
}

// Inspect only the raw references of already decoded members. Header strides
// follow GNU v4 framing; no type graph is decoded or allocated a second time.
fn member_context(
    source: &Source<'_>,
    uses: &mut BTreeMap<Vec<u8>, Option<usize>>,
    whole: &mut BTreeSet<Vec<u8>>,
    budget: &mut usize,
) -> Option<()> {
    let (end, strings) = wire::strings(source.ctf)?;
    let mut at = 52usize.checked_add(wire::word(source.ctf, 40)? as usize)?;
    for ty in &source.container.entries[0].dictionary.types {
        let info = wire::word(source.ctf, at.checked_add(4)?)?;
        let raw = wire::word(source.ctf, at.checked_add(8)?)?;
        let code = (info >> 26) as u8;
        let count = (info & 0x01ff_ffff) as usize;
        if code != ty.kind.code() {
            return None;
        }
        at = at.checked_add(12)?;
        if matches!(code, 0 | 1 | 2 | 4 | 6 | 7 | 8 | 14) && raw == u32::MAX {
            at = at.checked_add(8)?;
        }
        let (width, count) = match code {
            1 | 2 => (4, 1),
            4 => (12, 1),
            5 => (4, count.checked_add(count & 1)?),
            6 | 7 => {
                let (Kind::Struct { size, members } | Kind::Union { size, members }) = &ty.kind else { return None };
                let size = *size;
                if members.len() != count {
                    return None;
                }
                let width = if size >= 536_870_912 { 16usize } else { 12usize };
                for (index, member) in members.iter().enumerate() {
                    *budget = budget.checked_sub(member.name.len().checked_add(1)?)?;
                    let offset = wire::word(source.ctf, at.checked_add(index.checked_mul(width)?)?)?;
                    if uses.get(member.name.as_slice()).copied().flatten().is_none() {
                        continue;
                    }
                    let external = offset & 0x8000_0000 != 0;
                    let offset = (offset & 0x7fff_ffff) as usize;
                    let boundary = offset == 0 || strings.get(offset.checked_sub(1)?) == Some(&0);
                    let last = offset.checked_add(member.name.len())?;
                    if external
                        || !boundary
                        || strings.get(offset..last) != Some(member.name.as_slice())
                        || strings.get(last) != Some(&0)
                    {
                        uses.insert(member.name.clone(), None);
                    } else {
                        whole.insert(member.name.clone());
                    }
                }
                (width, count)
            }
            8 => (8, count),
            14 => (8, 1),
            0 | 3 | 9 | 10 | 11 | 12 | 13 => (0, 0),
            _ => return None,
        };
        at = at.checked_add(width.checked_mul(count)?)?;
        if at > end {
            return None;
        }
    }
    (at == end).then_some(())
}

/// Prove eligible member labels before the native merger consumes its inputs.
/// Unsupported layouts simply retain the ordinary complete-merger path.
pub fn prepare(sources: &[Source<'_>], limits: Limits) -> Result<Option<Prepared>> {
    let mut footprint = 72usize;
    for source in sources {
        let Some(size) = footprint
            .checked_add(source.ctf.len())
            .and_then(|n| n.checked_add(source.elf_strings.len()))
            .and_then(|n| n.checked_add(source.key.len()))
            .and_then(|n| n.checked_add(16))
        else {
            return Ok(None);
        };
        if size > wire::MAX_PLAN {
            return Ok(None);
        }
        footprint = size;
    }
    let mut comparison_budget = footprint.saturating_mul(4).min(1 << 20);
    let mut copied_names = 0usize;
    for source in sources {
        let Some(total) = copied_names
            .checked_add(source.read_usage.copied_strings)
            .and_then(|n| n.checked_add(source.metadata_name_bytes))
            .and_then(|n| n.checked_add(source.key.len()))
        else {
            return Ok(None);
        };
        if total > comparison_budget {
            return Ok(None);
        }
        copied_names = total;
    }
    let mut order: Vec<_> = sources.iter().collect();
    order.sort_unstable_by_key(|source| source.key);
    if order.windows(2).any(|pair| pair[0].key == pair[1].key) {
        return Ok(None);
    }
    let mut tags = BTreeMap::new();
    for source in &order {
        let [entry] = source.container.entries.as_slice() else { return Ok(None) };
        if source.container.model != 2
            || entry.dictionary.parent.is_some()
            || entry.dictionary.endian != Endian::Little
            || wire::strings(source.ctf).is_none()
        {
            return Ok(None);
        }
        for ty in &entry.dictionary.types {
            if matches!(ty.kind, Kind::Struct { .. } | Kind::Union { .. }) && !ty.name.is_empty() {
                *tags.entry((ty.kind.code(), ty.name.as_slice())).or_insert(0usize) += 1;
            }
        }
    }
    let mut uses = BTreeMap::new();
    let mut raw_owners = BTreeMap::new();
    let mut forbidden = BTreeSet::new();
    let mut bounds = [0; 5];
    let mut parsed = [0; 5];
    let mut metadata_names = 0usize;
    for (owner, source) in order.iter().enumerate() {
        let dict = &source.container.entries[0].dictionary;
        note(&mut uses, source.key.as_bytes(), None);
        forbidden.insert(source.key.as_bytes().to_vec());
        let used = source.read_usage;
        add(&mut parsed, [used.expanded_bytes, used.copied_strings, used.types, used.references, used.dictionaries])?;
        metadata_names =
            metadata_names.checked_add(source.metadata_name_bytes).context("CTF metadata usage overflow")?;
        bounds[1] = bounds[1].max(source.elf_strings.len());
        bounds[3] = bounds[3].max(source.symbol_count);
        for name in [source.container.entries[0].name.as_slice(), dict.cu_name.as_slice(), dict.parent_label.as_slice()]
        {
            note(&mut uses, name, None);
        }
        for label in &dict.labels {
            note(&mut uses, &label.name, None);
        }
        for binding in dict.objects.iter().chain(&dict.functions).chain(&dict.variables) {
            note(&mut uses, &binding.name, None);
        }
        for ty in &dict.types {
            note(&mut uses, &ty.name, None);
            if let Kind::Struct { members, .. } | Kind::Union { members, .. } = &ty.kind {
                let eligible =
                    (!ty.name.is_empty() && tags[&(ty.kind.code(), ty.name.as_slice())] == 1).then_some(owner);
                for member in members {
                    note(&mut uses, &member.name, eligible);
                }
            } else if let Kind::Enum { values, .. } = &ty.kind {
                for value in values {
                    note(&mut uses, &value.name, None);
                }
            }
        }
        for data in [wire::strings(source.ctf).context("CTF proof strings")?.1, source.elf_strings] {
            for name in data.split(|&byte| byte == 0).filter(|name| !name.is_empty()) {
                forbidden.insert(name.to_vec());
                note(&mut raw_owners, name, Some(owner));
            }
        }
    }
    maximize(&mut bounds, parsed);
    bounds[1] = bounds[1].max(metadata_names);
    let mut whole = BTreeSet::new();
    for source in &order {
        if member_context(source, &mut uses, &mut whole, &mut comparison_budget).is_none() {
            return Ok(None);
        }
    }
    let mut exhausted = false;
    whole.retain(|name| {
        name.len() <= 1
            || !uses.keys().any(|other| {
                let charge = other.len().min(name.len()).max(1);
                exhausted |= charge > comparison_budget;
                comparison_budget = comparison_budget.saturating_sub(charge);
                exhausted || other.len() < name.len() && name.ends_with(other)
            })
    });
    if exhausted {
        return Ok(None);
    }
    forbidden.extend(uses.keys().cloned());
    let owners: BTreeMap<_, _> = uses
        .into_iter()
        .filter_map(|(name, owner)| {
            let owner = owner?;
            (raw_owners.get(&name) == Some(&Some(owner)) && whole.contains(&name)).then_some((name, owner))
        })
        .collect();
    if owners.is_empty() {
        return Ok(None);
    }
    let mut saved = Vec::new();
    for (owner, source) in order.into_iter().enumerate() {
        let (start, strings) = wire::strings(source.ctf).context("CTF proof strings")?;
        let mut at = 0;
        let mut labels = Vec::new();
        for name in strings.split_inclusive(|&byte| byte == 0) {
            let value = &name[..name.len() - 1];
            if owners.get(value) == Some(&owner) {
                labels.push((start + at, value.to_vec()));
            }
            at += name.len();
        }
        saved.push(SourcePlan {
            key: source.key.as_bytes().to_vec(),
            ctf: source.ctf.to_vec(),
            context: source.elf_strings.to_vec(),
            labels,
        });
    }
    Ok(Some(Prepared { sources: saved, owners, forbidden, bounds, limits }))
}

fn nonmember_collision(container: &Container, owners: &BTreeMap<Vec<u8>, usize>) -> bool {
    let used = |name: &[u8]| owners.contains_key(name);
    for entry in &container.entries {
        let dictionary = &entry.dictionary;
        if [
            entry.name.as_slice(),
            dictionary.cu_name.as_slice(),
            dictionary.parent_label.as_slice(),
            dictionary.parent.as_deref().unwrap_or_default(),
        ]
        .into_iter()
        .any(used)
            || dictionary.labels.iter().any(|label| used(&label.name))
            || dictionary
                .objects
                .iter()
                .chain(&dictionary.functions)
                .chain(&dictionary.variables)
                .any(|binding| used(&binding.name))
        {
            return true;
        }
        for ty in &dictionary.types {
            if used(&ty.name) {
                return true;
            }
            if let Kind::Enum { values, .. } = &ty.kind
                && values.iter().any(|value| used(&value.name))
            {
                return true;
            }
        }
    }
    false
}

/// Complete a proof using the exact name slots emitted by the validated writer.
pub fn finish(
    mut prepared: Prepared,
    merged: &Container,
    output: &[u8],
    slots: &[u32],
    input_usage: Usage,
    output_usage: Usage,
) -> Result<Option<Vec<u8>>> {
    if nonmember_collision(merged, &prepared.owners) {
        return Ok(None);
    }
    let Some((start, pool)) = wire::strings(output) else { return Ok(None) };
    maximize(&mut prepared.bounds, counts(input_usage));
    maximize(&mut prepared.bounds, counts(output_usage));
    prepared.bounds[0] = prepared.bounds[0].max(output.len());
    let mut offsets = Vec::new();
    let mut names = Vec::new();
    let mut at = 0;
    for name in pool.split_inclusive(|&byte| byte == 0) {
        offsets.push(at);
        names.push(&name[..name.len() - 1]);
        at += name.len();
    }
    if names.first() != Some(&b"".as_slice()) || names.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Ok(None);
    }
    let mut refs = Vec::with_capacity(slots.len());
    let mut covered = vec![false; names.len()];
    for &slot in slots {
        let slot = slot as usize;
        if slot.checked_add(4).is_none_or(|end| end > start) {
            return Ok(None);
        }
        let value = wire::word(output, slot).context("CTF proof name slot")? as usize;
        let Ok(index) = offsets.binary_search(&value) else { return Ok(None) };
        refs.push((slot, index));
        covered[index] = true;
    }
    if covered.iter().any(|&covered| !covered) {
        return Ok(None);
    }
    refs.sort_unstable();
    ensure!(refs.windows(2).all(|pair| pair[0].0 + 4 <= pair[1].0), "overlapping CTF proof names");
    let owners: Vec<_> = names.iter().map(|name| prepared.owners.get(*name).copied()).collect();
    if !owners.iter().any(Option::is_some) {
        return Ok(None);
    }
    // Every replacement retains its original length. Names in the current
    // merged pool already participate in the final injective name mapping;
    // only reachable unused input names need a second collision table.
    let lengths: BTreeSet<_> =
        names.iter().zip(&owners).filter_map(|(name, owner)| owner.map(|_| name.len())).collect();
    prepared.forbidden.retain(|name| lengths.contains(&name.len()) && names.binary_search(&name.as_slice()).is_err());
    let mut estimate = 72usize;
    for size in [start, pool.len(), owners.len().saturating_mul(16), refs.len().saturating_mul(8), 4] {
        let Some(total) = estimate.checked_add(size) else { return Ok(None) };
        estimate = total;
    }
    for name in &prepared.forbidden {
        let Some(total) = estimate.checked_add(name.len()).and_then(|n| n.checked_add(1)) else { return Ok(None) };
        estimate = total;
        let Some(total) = estimate.checked_add(8) else { return Ok(None) };
        estimate = total;
    }
    estimate = estimate.saturating_add(4);
    for source in &prepared.sources {
        for size in
            [source.key.len(), source.ctf.len(), source.context.len(), 16, source.labels.len().saturating_mul(12)]
        {
            let Some(total) = estimate.checked_add(size) else { return Ok(None) };
            estimate = total;
        }
    }
    if estimate > wire::MAX_PLAN {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(estimate);
    bytes.extend_from_slice(wire::MAGIC);
    for bound in prepared.bounds {
        wire::put64(&mut bytes, bound)?;
    }
    for count in [start, output.len(), pool.len(), names.len(), refs.len(), prepared.sources.len()] {
        wire::put32(&mut bytes, count)?;
    }
    bytes.extend_from_slice(&output[..start]);
    bytes.extend_from_slice(pool);
    let mut representative = vec![u32::MAX; names.len()];
    for &(slot, index) in &refs {
        representative[index] = representative[index].min(slot as u32);
    }
    for (index, owner) in owners.iter().enumerate() {
        wire::put32(&mut bytes, offsets[index])?;
        wire::put32(&mut bytes, names[index].len())?;
        bytes.extend_from_slice(&owner.map_or(u32::MAX, |owner| owner as u32).to_le_bytes());
        bytes.extend_from_slice(&representative[index].to_le_bytes());
    }
    for (slot, index) in refs {
        wire::put32(&mut bytes, slot)?;
        wire::put32(&mut bytes, index)?;
    }
    let mut forbidden = Vec::new();
    let mut forbidden_rows = Vec::new();
    for name in prepared.forbidden {
        forbidden_rows.push((forbidden.len(), name.len()));
        forbidden.extend_from_slice(&name);
        forbidden.push(0);
    }
    wire::blob(&mut bytes, &forbidden)?;
    wire::put32(&mut bytes, forbidden_rows.len())?;
    for (offset, size) in forbidden_rows {
        wire::put32(&mut bytes, offset)?;
        wire::put32(&mut bytes, size)?;
    }
    for (owner, source) in prepared.sources.into_iter().enumerate() {
        wire::blob(&mut bytes, &source.key)?;
        wire::blob(&mut bytes, &source.ctf)?;
        wire::blob(&mut bytes, &source.context)?;
        let labels: Vec<_> = source
            .labels
            .into_iter()
            .filter_map(|(offset, name)| {
                let index = names.binary_search(&name.as_slice()).ok()?;
                (owners[index] == Some(owner)).then_some((offset, name.len(), index))
            })
            .collect();
        wire::put32(&mut bytes, labels.len())?;
        for (offset, size, index) in labels {
            for value in [offset, size, index] {
                wire::put32(&mut bytes, value)?;
            }
        }
    }
    if bytes.len() > wire::MAX_PLAN || !wire::within(prepared.bounds, prepared.limits) {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Apply a sealed projection. A failed specialization keeps the complete merger.
pub fn apply(plan: &[u8], current: &[u8], changed: &[Changed<'_>], limits: Limits) -> Result<Option<Outcome>> {
    patch::apply(plan, current, changed, limits)
}
