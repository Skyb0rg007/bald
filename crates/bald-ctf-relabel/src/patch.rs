use anyhow::{Context, Result, ensure};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_ctf_types::Limits;
use std::cmp::Ordering;

use crate::wire::{self, Cursor};
use crate::{Changed, Outcome};

#[inline]
fn compare(left: &[u8], right: &[u8]) -> Ordering {
    let first = left.first().cmp(&right.first());
    if first.is_eq() { left.cmp(right) } else { first }
}

struct Source<'a> {
    key: &'a [u8],
    ctf: &'a [u8],
    context: &'a [u8],
    labels: &'a [[u8; 12]],
}
struct Table<'a, const WIDTH: usize> {
    pool: &'a [u8],
    rows: &'a [[u8; WIDTH]],
}
struct Plan<'a> {
    template: &'a [u8],
    prefix: &'a [u8],
    names: Table<'a, 16>,
    slots: &'a [[u8; 8]],
    forbidden: Table<'a, 8>,
    sources: Vec<Source<'a>>,
}

fn number(row: &[u8], at: usize) -> usize {
    wire::word(row, at).unwrap_or(u32::MAX) as usize
}

impl<const WIDTH: usize> Table<'_, WIDTH> {
    fn name(&self, index: usize) -> &[u8] {
        let row = &self.rows[index];
        let start = number(row, 0);
        &self.pool[start..start + number(row, 4)]
    }
    fn contains(&self, value: &[u8]) -> bool {
        self.rows
            .binary_search_by(|row| {
                let start = number(row, 0);
                compare(&self.pool[start..start + number(row, 4)], value)
            })
            .is_ok()
    }
}

fn table<'a, const WIDTH: usize>(pool: &'a [u8], rows: &'a [[u8; WIDTH]]) -> Result<Table<'a, WIDTH>> {
    let mut previous = None;
    let mut cursor = 0;
    let mut endings = memchr::memchr_iter(0, pool);
    for row in rows {
        let offset = number(row, 0);
        let size = number(row, 4);
        let end = offset.checked_add(size).context("CTF proof string overflow")?;
        ensure!(offset == cursor && endings.next() == Some(end), "invalid CTF proof string boundary");
        let name = pool.get(offset..end).context("CTF proof string extent")?;
        ensure!(previous.is_none_or(|old| compare(old, name).is_lt()), "invalid CTF proof string order");
        previous = Some(name);
        cursor = end + 1;
    }
    ensure!(cursor == pool.len(), "CTF proof strings are not covered");
    Ok(Table { pool, rows })
}

fn parse(data: &[u8], limits: Limits) -> Result<Option<Plan<'_>>> {
    ensure!(data.len() <= wire::MAX_PLAN, "CTF relabel proof exceeds limit");
    let mut cursor = Cursor::new(data);
    ensure!(cursor.take(8)? == wire::MAGIC, "invalid CTF relabel proof");
    let mut bounds = [0; 5];
    for bound in &mut bounds {
        *bound = cursor.wide()?;
    }
    if !wire::within(bounds, limits) {
        return Ok(None);
    }
    let start = cursor.word()?;
    let length = cursor.word()?;
    let pool_size = cursor.word()?;
    let name_count = cursor.word()?;
    let slot_count = cursor.word()?;
    let source_count = cursor.word()?;
    ensure!(start.checked_add(pool_size) == Some(length), "CTF proof output extent differs");
    let template = cursor.take(length)?;
    let (prefix, pool) = template.split_at(start);
    let names = table(pool, cursor.rows(name_count, 16)?.as_chunks::<16>().0)?;
    ensure!(name_count != 0 && names.name(0).is_empty(), "invalid CTF proof empty name");
    let slots = cursor.rows(slot_count, 8)?.as_chunks::<8>().0;
    let mut end = 0;
    for row in slots {
        let at = number(row, 0);
        let index = number(row, 4);
        ensure!(
            at >= end && at.checked_add(4).is_some_and(|end| end <= start) && index < name_count,
            "invalid CTF proof name slot"
        );
        ensure!(
            wire::word(prefix, at).map(|offset| offset as usize) == Some(number(&names.rows[index], 0)),
            "CTF proof name slot identity differs"
        );
        end = at + 4;
    }
    for row in names.rows {
        ensure!(number(row, 8) == u32::MAX as usize || number(row, 8) < source_count, "invalid CTF proof owner");
        let at = number(row, 12);
        ensure!(
            wire::word(prefix, at).map(|offset| offset as usize) == Some(number(row, 0)),
            "missing CTF proof representative"
        );
    }
    let forbidden_pool = cursor.blob()?;
    let forbidden_count = cursor.word()?;
    let forbidden = table(forbidden_pool, cursor.rows(forbidden_count, 8)?.as_chunks::<8>().0)?;
    ensure!(source_count <= data.len() / 68 && source_count <= bounds[4], "CTF proof source count exceeds extent");
    let mut sources = Vec::with_capacity(source_count.min(64));
    for owner in 0..source_count {
        let key = cursor.blob()?;
        let ctf = cursor.blob()?;
        let context = cursor.blob()?;
        let count = cursor.word()?;
        let labels = cursor.rows(count, 12)?.as_chunks::<12>().0;
        let (string_start, _) = wire::strings(ctf).context("invalid CTF proof source")?;
        let mut previous = string_start;
        for row in labels {
            let at = number(row, 0);
            let size = number(row, 4);
            let index = number(row, 8);
            let end = at.checked_add(size).context("CTF proof label overflow")?;
            ensure!(at >= previous && index < name_count && ctf.get(end) == Some(&0), "invalid CTF proof label range");
            ensure!(
                ctf.get(at..end) == Some(names.name(index)) && number(&names.rows[index], 8) == owner,
                "invalid CTF proof label identity"
            );
            previous = end + 1;
        }
        sources.push(Source { key, ctf, context, labels });
    }
    cursor.end()?;
    ensure!(sources.windows(2).all(|pair| pair[0].key < pair[1].key), "duplicate CTF proof source");
    Ok(Some(Plan { template, prefix, names, slots, forbidden, sources }))
}

struct Current<'a> {
    pool: &'a [u8],
    values: Vec<&'a [u8]>,
    origin: Vec<usize>,
}

fn current<'a>(plan: &'a Plan<'_>, image: &'a [u8]) -> Option<Current<'a>> {
    let count = plan.names.rows.len();
    // Exact equality to the validated sealed output proves every current
    // invariant at once. Repeated edits use the complete bijection below.
    if image == plan.template {
        return Some(Current {
            pool: plan.names.pool,
            values: (0..count).map(|index| plan.names.name(index)).collect(),
            origin: (0..count).collect(),
        });
    }
    let pool = image.get(plan.prefix.len()..)?;
    let mut values = Vec::with_capacity(count);
    let mut offsets = Vec::with_capacity(count);
    let mut start = 0;
    for end in memchr::memchr_iter(0, pool) {
        let name = &pool[start..end];
        if values.len() == count || values.last().is_some_and(|&old| compare(old, name).is_ge()) {
            return None;
        }
        offsets.push(start);
        values.push(name);
        start = end + 1;
    }
    if start != pool.len() || values.len() != count {
        return None;
    }
    let dense = (pool.len() <= 4096).then(|| {
        let mut dense = vec![usize::MAX; pool.len()];
        for (index, &offset) in offsets.iter().enumerate() {
            dense[offset] = index;
        }
        dense
    });
    let mut origin = vec![usize::MAX; count];
    let mut used = vec![false; count];
    let mut previous = 0;
    for row in plan.slots {
        let at = number(row, 0);
        let index = number(row, 4);
        if image.get(previous..at) != Some(&plan.prefix[previous..at]) {
            return None;
        }
        previous = at + 4;
        let offset = wire::word(image, at)? as usize;
        let actual =
            if let Some(dense) = &dense { *dense.get(offset)? } else { offsets.binary_search(&offset).ok()? };
        if actual == usize::MAX {
            return None;
        }
        if origin[index] == usize::MAX {
            if used[actual]
                || number(&plan.names.rows[index], 8) == u32::MAX as usize && values[actual] != plan.names.name(index)
            {
                return None;
            }
            used[actual] = true;
            origin[index] = actual;
        } else if origin[index] != actual {
            return None;
        }
    }
    if image.get(previous..plan.prefix.len()) != Some(&plan.prefix[previous..])
        || origin.contains(&usize::MAX)
        || used.contains(&false)
    {
        return None;
    }
    Some(Current { pool, values, origin })
}

fn single(values: &[&[u8]], index: usize, pool: &[u8]) -> Option<(Vec<u8>, Vec<u32>)> {
    let position = |name: &[u8]| (name.as_ptr() as usize).checked_sub(pool.as_ptr() as usize);
    let start = if index == 0 { 0 } else { position(values[index - 1])?.checked_add(values[index - 1].len() + 1)? };
    let end = if index + 1 == values.len() { pool.len() } else { position(values[index + 1])? };
    let width = end.checked_sub(start)?;
    let new = values[index];
    if width != new.len().checked_add(1)? {
        return None;
    }
    // Removing one entry leaves a sorted virtual array. Find the new entry's
    // insertion point without sorting or rebuilding every unchanged name.
    let fixed = |at: usize| values[at + usize::from(at >= index)];
    let (mut low, mut high) = (0, values.len() - 1);
    while low < high {
        let middle = low + (high - low) / 2;
        if compare(fixed(middle), new).is_lt() { low = middle + 1 } else { high = middle }
    }
    if low + 1 < values.len() && fixed(low) == new {
        return None;
    }
    let gap = if low + 1 == values.len() { pool.len() } else { position(fixed(low))? };
    let destination = gap.checked_sub(if gap > start { width } else { 0 })?;
    let mut bytes = Vec::with_capacity(pool.len());
    if destination < start {
        bytes.extend_from_slice(pool.get(..destination)?);
        bytes.extend_from_slice(new);
        bytes.push(0);
        bytes.extend_from_slice(pool.get(destination..start)?);
        bytes.extend_from_slice(pool.get(end..)?);
    } else {
        let after = destination.checked_add(width)?;
        bytes.extend_from_slice(pool.get(..start)?);
        bytes.extend_from_slice(pool.get(end..after)?);
        bytes.extend_from_slice(new);
        bytes.push(0);
        bytes.extend_from_slice(pool.get(after..)?);
    }
    let mut offsets = Vec::with_capacity(values.len());
    let mut at = 0usize;
    for (current, name) in values.iter().enumerate() {
        let offset = if current == index {
            destination
        } else if destination < start && (destination..start).contains(&at) {
            at.checked_add(width)?
        } else if destination > start && (end..destination.checked_add(width)?).contains(&at) {
            at.checked_sub(width)?
        } else {
            at
        };
        offsets.push(u32::try_from(offset).ok()?);
        at = at.checked_add(name.len())?.checked_add(1)?;
    }
    (bytes.len() == pool.len() && at == pool.len()).then_some((bytes, offsets))
}

fn encode(values: &[&[u8]], changed: &mut [usize], pool: &[u8]) -> Option<(Vec<u8>, Vec<u32>)> {
    if let [index] = changed {
        return single(values, *index, pool);
    }
    changed.sort_unstable_by_key(|&index| values[index]);
    if changed.windows(2).any(|pair| values[pair[0]] == values[pair[1]]) {
        return None;
    }
    let mut marked = vec![false; values.len()];
    for &index in changed.iter() {
        marked[index] = true;
    }
    let mut bytes = Vec::with_capacity(pool.len());
    let mut offsets = vec![0; values.len()];
    let mut pending = None;
    let mut position = 0usize;
    let flush = |pending: &mut Option<(usize, usize)>, bytes: &mut Vec<u8>| {
        if let Some((start, end)) = pending.take() {
            bytes.extend_from_slice(pool.get(start..end)?);
        }
        Some(())
    };
    let mut next = 0;
    for fixed in 0..values.len() {
        if marked[fixed] {
            flush(&mut pending, &mut bytes)?;
            continue;
        }
        while next < changed.len() && values[changed[next]] < values[fixed] {
            flush(&mut pending, &mut bytes)?;
            let index = changed[next];
            offsets[index] = u32::try_from(position).ok()?;
            bytes.extend_from_slice(values[index]);
            bytes.push(0);
            position = bytes.len();
            next += 1;
        }
        if next < changed.len() && values[changed[next]] == values[fixed] {
            return None;
        }
        let start = (values[fixed].as_ptr() as usize).checked_sub(pool.as_ptr() as usize)?;
        let end = start.checked_add(values[fixed].len())?.checked_add(1)?;
        if pending.is_some_and(|(_, previous)| previous != start) {
            flush(&mut pending, &mut bytes)?;
        }
        pending = Some((pending.map_or(start, |(start, _)| start), end));
        offsets[fixed] = u32::try_from(position).ok()?;
        position = position.checked_add(values[fixed].len())?.checked_add(1)?;
    }
    flush(&mut pending, &mut bytes)?;
    for &index in &changed[next..] {
        offsets[index] = u32::try_from(bytes.len()).ok()?;
        bytes.extend_from_slice(values[index]);
        bytes.push(0);
    }
    if bytes.len() != pool.len() {
        return None;
    }
    Some((bytes, offsets))
}

pub fn apply(data: &[u8], image: &[u8], changes: &[Changed<'_>], limits: Limits) -> Result<Option<Outcome>> {
    let Some(plan) = parse(data, limits)? else { return Ok(None) };
    if image.len() != plan.template.len() {
        return Ok(None);
    }
    let mut changes: Vec<_> = changes.iter().collect();
    changes.sort_unstable_by_key(|change| change.key);
    if changes.windows(2).any(|pair| pair[0].key == pair[1].key) {
        return Ok(None);
    }
    // With every mutable owner supplied, the checked source bytes determine
    // the entire desired dictionary independently of its previous output.
    // Partial updates still prove the complete current name bijection.
    let complete = plan.names.rows.iter().all(|row| {
        let owner = number(row, 8);
        owner == u32::MAX as usize
            || changes.binary_search_by_key(&plan.sources[owner].key, |change| change.key.as_bytes()).is_ok()
    });
    let basis = if complete { plan.template } else { image };
    let Some(Current { pool, mut values, origin }) = current(&plan, basis) else { return Ok(None) };
    let mut proposed = vec![None; origin.len()];
    for change in changes {
        let Ok(owner) = plan.sources.binary_search_by_key(&change.key.as_bytes(), |source| source.key) else {
            if change.ctf.is_some() {
                return Ok(None);
            }
            continue;
        };
        let source = &plan.sources[owner];
        let Some(ctf) = change.ctf else { return Ok(None) };
        if ctf.len() != source.ctf.len() || change.elf_strings != source.context {
            return Ok(None);
        }
        let mut at = 0;
        for row in source.labels {
            let start = number(row, 0);
            let size = number(row, 4);
            let index = number(row, 8);
            let end = start + size;
            if ctf[at..start] != source.ctf[at..start] || ctf[end] != 0 || memchr::memchr(0, &ctf[start..end]).is_some()
            {
                return Ok(None);
            }
            let new = &ctf[start..end];
            if proposed[index].is_some_and(|old| old != new)
                || (new != plan.names.name(index) && new != values[origin[index]] && plan.forbidden.contains(new))
            {
                return Ok(None);
            }
            proposed[index] = Some(new);
            at = end;
        }
        if ctf[at..] != source.ctf[at..] {
            return Ok(None);
        }
    }
    let mut changed = Vec::new();
    for (original, new) in proposed.into_iter().enumerate() {
        if let Some(new) = new {
            let index = origin[original];
            if values[index] != new {
                values[index] = new;
                changed.push(index);
            }
        }
    }
    if changed.is_empty() {
        return Ok(Some(if complete && image != basis { Outcome::Bytes(basis.to_vec()) } else { Outcome::Unchanged }));
    }
    let Some((strings, offsets)) = encode(&values, &mut changed, pool) else { return Ok(None) };
    let mut output = Vec::with_capacity(image.len());
    output.extend_from_slice(&basis[..plan.prefix.len()]);
    output.extend_from_slice(&strings);
    for row in plan.slots {
        let at = number(row, 0);
        Le::put_at::<u32>(&mut output, at, offsets[origin[number(row, 4)]]);
    }
    Ok(Some(if complete && output == image { Outcome::Unchanged } else { Outcome::Bytes(output) }))
}
