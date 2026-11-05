//! Resource-bounded validation of owned, endian-independent CTF data.
#![forbid(unsafe_code)]

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bald_ctf_types::{CHILD_BIT, Container, Dictionary, Kind, Limits, Type, TypeId};

const MAX_VLEN: usize = 0x01ff_ffff;
const MAX_SIZE: u64 = 0xffff_fffe;
const LARGE_MEMBERS: u64 = 536_870_912;

/// Validated resource totals, with the same accounting as [`validate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub bytes: usize,
    pub strings: usize,
    pub types: usize,
    pub references: usize,
    pub dictionaries: usize,
}

fn charge(total: &mut usize, amount: usize, limit: usize, what: &str) -> Result<()> {
    *total = total.checked_add(amount).ok_or_else(|| anyhow!("CTF {what} total overflow"))?;
    ensure!(*total <= limit, "CTF {what} limit exceeded: {} > {limit}", *total);
    Ok(())
}

// Diagnostics must not replicate adversarially large input strings.
fn name_hint(name: &[u8]) -> &[u8] {
    &name[..name.len().min(64)]
}

impl Usage {
    fn bytes(&mut self, n: usize, limits: Limits) -> Result<()> {
        charge(&mut self.bytes, n, limits.max_bytes, "byte")
    }
    fn records(&mut self, n: usize, width: usize, limits: Limits) -> Result<()> {
        self.bytes(n.checked_mul(width).ok_or_else(|| anyhow!("CTF record size overflow"))?, limits)
    }
    fn name(&mut self, value: &[u8], limits: Limits) -> Result<()> {
        ensure!(!value.contains(&0), "CTF name contains embedded NUL");
        let n = value.len().checked_add(1).ok_or_else(|| anyhow!("CTF string size overflow"))?;
        charge(&mut self.strings, n, limits.max_strings, "string byte")?;
        self.bytes(n, limits)
    }
    fn refs(&mut self, n: usize, limits: Limits) -> Result<()> {
        charge(&mut self.references, n, limits.max_references, "reference")
    }
}

/// Validate all dictionaries and references without recursively traversing types.
///
/// Budgets apply to the whole container. `max_bytes` bounds the represented
/// uncompressed records and string occurrences (before string deduplication),
/// and `max_strings` bounds string bytes including terminating NULs. Readers
/// additionally bound the original wire buffer before allocating the IR.
/// Type cycles are legal; parent dictionaries must form a one-level hierarchy.
pub fn validate(container: &Container, limits: Limits) -> Result<()> {
    validate_many(std::iter::once(container), limits)
}

/// Validate separately scoped input containers against a cumulative budget.
/// Parent names resolve only within the container that declares the child.
pub fn validate_many<'a>(containers: impl IntoIterator<Item = &'a Container>, limits: Limits) -> Result<()> {
    validate_many_usage(containers, limits).map(|_| ())
}

/// Validate one container and report its cumulative resource usage. Useful for
/// reducing the remaining budget before retaining the next decoded input.
pub fn usage(container: &Container, limits: Limits) -> Result<Usage> {
    validate_many_usage(std::iter::once(container), limits)
}

/// Validate independent inputs and retain their already-computed aggregate usage.
pub fn usage_many<'a>(containers: impl IntoIterator<Item = &'a Container>, limits: Limits) -> Result<Usage> {
    validate_many_usage(containers, limits)
}

fn validate_many_usage<'a>(containers: impl IntoIterator<Item = &'a Container>, limits: Limits) -> Result<Usage> {
    let mut budget = Usage::default();
    for container in containers {
        ensure!(container.model <= 2, "invalid CTF data model {}", container.model);
        charge(&mut budget.dictionaries, container.entries.len(), limits.max_dictionaries, "dictionary")?;
        // Preflight all counts before allocating graph-dependent scratch space.
        let previous_types = budget.types;
        for (i, entry) in container.entries.iter().enumerate() {
            preflight(&entry.name, &entry.dictionary, limits, &mut budget)
                .with_context(|| format!("CTF dictionary {i} ({:?})", name_hint(&entry.name)))?;
        }
        validate_graph(container, budget.types - previous_types)?;
    }
    Ok(budget)
}

fn validate_graph(container: &Container, type_count: usize) -> Result<()> {
    let mut roots: HashMap<&[u8], Option<usize>> = HashMap::new();
    let mut names: HashMap<&[u8], ()> = HashMap::new();
    for (i, entry) in container.entries.iter().enumerate() {
        names.insert(&entry.name, ());
        if entry.dictionary.parent.is_none() {
            roots.entry(&entry.name).and_modify(|n| *n = None).or_insert(Some(i));
        }
    }
    let mut parents = Vec::with_capacity(container.entries.len());
    for (i, entry) in container.entries.iter().enumerate() {
        let parent = if let Some(name) = entry.dictionary.parent.as_deref() {
            ensure!(!name.is_empty(), "CTF dictionary {i} has an empty parent name");
            match roots.get(name) {
                Some(Some(index)) => Some(*index),
                Some(None) => bail!("CTF dictionary {i} has ambiguous parent {:?}", name_hint(name)),
                None if names.contains_key(name) => {
                    bail!(
                        "CTF dictionary {i} parent {:?} is a child: nested or cyclic parent hierarchy",
                        name_hint(name)
                    )
                }
                None => bail!("CTF dictionary {i} is missing parent {:?}", name_hint(name)),
            }
        } else {
            None
        };
        parents.push(parent);
    }
    let mut offsets = Vec::with_capacity(container.entries.len());
    let mut nodes = Vec::with_capacity(type_count);
    for (di, entry) in container.entries.iter().enumerate() {
        offsets.push(nodes.len());
        for (ti, ty) in entry.dictionary.types.iter().enumerate() {
            nodes.push((di, ti, ty));
        }
    }
    let resolver = Resolver { container, parents: &parents, offsets: &offsets };
    for (di, entry) in container.entries.iter().enumerate() {
        let dict = &entry.dictionary;
        let mut visible = HashMap::new();
        for (ti, ty) in dict.types.iter().enumerate() {
            if ty.root && !ty.name.is_empty() {
                let namespace = ty.tag().map_or(0, |(kind, _)| kind);
                ensure!(
                    visible.insert((namespace, ty.name.as_slice()), ti).is_none(),
                    "CTF dictionary {di} has duplicate root-visible name {:?} in namespace {namespace}",
                    name_hint(&ty.name)
                );
            }
            let mut result = Ok(());
            ty.kind.for_each_ref(|id| {
                if result.is_ok() {
                    result = resolver.resolve(di, id).map(|_| ());
                }
            });
            result.with_context(|| format!("CTF dictionary {di} type {}", ti + 1))?;
        }
        for binding in dict.objects.iter().chain(&dict.functions).chain(&dict.variables) {
            resolver
                .resolve(di, binding.ty)
                .with_context(|| format!("CTF dictionary {di} symbol {:?}", name_hint(&binding.name)))?;
        }
        for label in &dict.labels {
            resolver
                .resolve(di, label.last_type)
                .with_context(|| format!("CTF dictionary {di} label {:?}", name_hint(&label.name)))?;
        }
    }
    let terminals = terminals(&nodes, &resolver)?;
    for (node, &(di, ti, ty)) in nodes.iter().enumerate() {
        check_kind(ty, di, &resolver, &nodes, &terminals)
            .with_context(|| format!("CTF dictionary {di} type {} (node {node})", ti + 1))?;
    }
    Ok(())
}

fn preflight(name: &[u8], dict: &Dictionary, limits: Limits, budget: &mut Usage) -> Result<()> {
    ensure!(dict.types.len() < CHILD_BIT as usize, "too many CTF types for type ID space");
    charge(&mut budget.types, dict.types.len(), limits.max_types, "type")?;
    budget.bytes(52, limits)?;
    budget.name(name, limits)?;
    if let Some(parent) = &dict.parent {
        budget.name(parent, limits)?;
    }
    budget.name(&dict.parent_label, limits)?;
    budget.name(&dict.cu_name, limits)?;
    for binding in dict.objects.iter().chain(&dict.functions).chain(&dict.variables) {
        budget.name(&binding.name, limits)?;
        budget.bytes(8, limits)?;
        budget.refs(1, limits)?;
    }
    for label in &dict.labels {
        budget.name(&label.name, limits)?;
        budget.bytes(8, limits)?;
        budget.refs(1, limits)?;
    }
    for ty in &dict.types {
        budget.name(&ty.name, limits)?;
        budget.bytes(12, limits)?;
        match &ty.kind {
            Kind::Unknown | Kind::Forward { .. } => {}
            Kind::Integer { .. } | Kind::Float { .. } => budget.bytes(4, limits)?,
            Kind::Pointer(_) | Kind::Typedef(_) | Kind::Volatile(_) | Kind::Const(_) | Kind::Restrict(_) => {
                budget.refs(1, limits)?
            }
            Kind::Slice { .. } => {
                budget.bytes(8, limits)?;
                budget.refs(1, limits)?;
            }
            Kind::Array { .. } => {
                budget.bytes(12, limits)?;
                budget.refs(2, limits)?;
            }
            Kind::Function { args, variadic, .. } => {
                let count = args
                    .len()
                    .checked_add(usize::from(*variadic))
                    .ok_or_else(|| anyhow!("CTF function argument count overflow"))?;
                ensure!(count <= MAX_VLEN, "CTF function exceeds vlen field");
                budget.records(count + (count & 1), 4, limits)?;
                budget
                    .refs(args.len().checked_add(1).ok_or_else(|| anyhow!("CTF reference count overflow"))?, limits)?;
            }
            Kind::Struct { size, members } | Kind::Union { size, members } => {
                ensure!(members.len() <= MAX_VLEN, "CTF member count exceeds vlen field");
                if *size >= LARGE_MEMBERS {
                    budget.bytes(8, limits)?;
                }
                budget.records(members.len(), if *size >= LARGE_MEMBERS { 16 } else { 12 }, limits)?;
                budget.refs(members.len(), limits)?;
                for member in members {
                    budget.name(&member.name, limits)?;
                }
            }
            Kind::Enum { size, values } => {
                if *size > MAX_SIZE {
                    budget.bytes(8, limits)?;
                }
                ensure!(values.len() <= MAX_VLEN, "CTF enumerator count exceeds vlen field");
                budget.records(values.len(), 8, limits)?;
                for value in values {
                    budget.name(&value.name, limits)?;
                }
            }
        }
    }
    Ok(())
}

struct Resolver<'a> {
    container: &'a Container,
    parents: &'a [Option<usize>],
    offsets: &'a [usize],
}

impl Resolver<'_> {
    fn resolve(&self, dictionary: usize, id: TypeId) -> Result<Option<usize>> {
        if id.0 == 0 {
            return Ok(None);
        }
        let index = (id.0 & !CHILD_BIT) as usize;
        ensure!(index != 0, "invalid CTF child type ID {:#x}", id.0);
        let owner = if id.0 & CHILD_BIT != 0 {
            ensure!(self.parents[dictionary].is_some(), "child type ID {:#x} in a root dictionary", id.0);
            dictionary
        } else {
            self.parents[dictionary].unwrap_or(dictionary)
        };
        ensure!(
            index <= self.container.entries[owner].dictionary.types.len(),
            "unresolved CTF type ID {:#x} in dictionary {dictionary}",
            id.0
        );
        Ok(Some(self.offsets[owner] + index - 1))
    }
}

#[derive(Clone, Copy)]
enum Terminal {
    Node(usize),
    Void,
    Cycle,
}

/// Collapse single-reference aliases once, in linear time, using an explicit
/// path. Cyclic aliases remain valid graphs, but cannot stand in for a scalar.
fn terminals(nodes: &[(usize, usize, &Type)], resolver: &Resolver<'_>) -> Result<Vec<Terminal>> {
    #[derive(Clone, Copy)]
    enum Visit {
        Unvisited,
        OnPath,
        Done(Terminal),
    }
    let mut state = vec![Visit::Unvisited; nodes.len()];
    let mut path = Vec::new();
    for start in 0..nodes.len() {
        if let Visit::Done(_) = state[start] {
            continue;
        }
        path.clear();
        let mut current = start;
        let terminal = loop {
            match state[current] {
                Visit::Done(terminal) => break terminal,
                Visit::OnPath => break Terminal::Cycle,
                Visit::Unvisited => {}
            }
            state[current] = Visit::OnPath;
            path.push(current);
            let (di, _, ty) = nodes[current];
            let next = match ty.kind {
                Kind::Typedef(id)
                | Kind::Volatile(id)
                | Kind::Const(id)
                | Kind::Restrict(id)
                | Kind::Slice { base: id, .. } => Some(id),
                Kind::Unknown
                | Kind::Integer { .. }
                | Kind::Float { .. }
                | Kind::Pointer(_)
                | Kind::Array { .. }
                | Kind::Function { .. }
                | Kind::Struct { .. }
                | Kind::Union { .. }
                | Kind::Enum { .. }
                | Kind::Forward { .. } => None,
            };
            let Some(id) = next else {
                break Terminal::Node(current);
            };
            let Some(next) = resolver.resolve(di, id)? else {
                break Terminal::Void;
            };
            current = next;
        };
        for &node in &path {
            state[node] = Visit::Done(terminal);
        }
    }
    Ok(state
        .into_iter()
        .map(|visit| match visit {
            Visit::Done(terminal) => terminal,
            Visit::Unvisited | Visit::OnPath => Terminal::Cycle,
        })
        .collect())
}

fn scalar(encoding: u32, size: u64, float: bool) -> Result<()> {
    ensure!(size <= MAX_SIZE, "CTF scalar requires a short size record");
    let format = encoding >> 24;
    if float {
        ensure!((1..=12).contains(&format), "invalid CTF floating-point encoding {format}");
    } else {
        ensure!(format & !0x0f == 0, "invalid CTF integer encoding {format:#x}");
    }
    let offset = (encoding >> 16) & 0xff;
    let bits = encoding & 0xffff;
    ensure!(u64::from(offset) + u64::from(bits) <= size * 8, "CTF scalar encoding exceeds its size");
    Ok(())
}

fn check_kind(
    ty: &Type,
    di: usize,
    resolver: &Resolver<'_>,
    nodes: &[(usize, usize, &Type)],
    terminals: &[Terminal],
) -> Result<()> {
    match &ty.kind {
        Kind::Unknown
        | Kind::Pointer(_)
        | Kind::Typedef(_)
        | Kind::Volatile(_)
        | Kind::Const(_)
        | Kind::Restrict(_) => {}
        Kind::Function { args, variadic, .. } => {
            ensure!(
                *variadic || args.last().is_none_or(|id| id.0 != 0),
                "CTF nonvariadic function ends with a zero argument (varargs sentinel)"
            );
        }
        Kind::Integer { size, encoding } => scalar(*encoding, *size, false)?,
        Kind::Float { size, encoding } => scalar(*encoding, *size, true)?,
        Kind::Forward { kind } => {
            ensure!((6..=8).contains(kind), "CTF forward target kind must be struct, union, or enum")
        }
        Kind::Struct { size, members } | Kind::Union { size, members } => {
            for member in members {
                ensure!(
                    u128::from(member.offset) <= u128::from(*size) * 8,
                    "CTF member {:?} offset exceeds aggregate size",
                    name_hint(&member.name)
                );
                ensure!(
                    *size >= LARGE_MEMBERS || member.offset <= u64::from(u32::MAX),
                    "CTF member offset requires a large aggregate"
                );
            }
        }
        Kind::Enum { values, .. } => {
            ensure!(values.iter().all(|v| !v.name.is_empty()), "CTF enumerator name is empty");
        }
        Kind::Slice { size: slice_size, base, offset, bits } => {
            ensure!(*slice_size <= MAX_SIZE, "CTF slice requires a short size record");
            ensure!(ty.name.is_empty(), "CTF slice must be nameless");
            let node = resolver.resolve(di, *base)?.ok_or_else(|| anyhow!("CTF slice has void base"))?;
            let Terminal::Node(target) = terminals[node] else {
                bail!("CTF slice has no scalar base");
            };
            let size = match nodes[target].2.kind {
                Kind::Integer { size, .. } | Kind::Float { size, .. } | Kind::Enum { size, .. } => size,
                Kind::Unknown
                | Kind::Pointer(_)
                | Kind::Array { .. }
                | Kind::Function { .. }
                | Kind::Struct { .. }
                | Kind::Union { .. }
                | Kind::Forward { .. }
                | Kind::Typedef(_)
                | Kind::Volatile(_)
                | Kind::Const(_)
                | Kind::Restrict(_)
                | Kind::Slice { .. } => bail!("CTF slice base is not scalar"),
            };
            ensure!(u128::from(*offset) + u128::from(*bits) <= u128::from(size) * 8, "CTF slice exceeds base size");
        }
        Kind::Array { index, .. } => {
            if let Some(node) = resolver.resolve(di, *index)? {
                let Terminal::Node(target) = terminals[node] else {
                    bail!("CTF array index has no integral type");
                };
                ensure!(
                    matches!(nodes[target].2.kind, Kind::Integer { .. } | Kind::Enum { .. } | Kind::Unknown),
                    "CTF array index is not integral"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
