//! Native graph linker for GNU CTF dictionaries and archives.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_ctf_dedup::partition;
use bald_ctf_types::{Binding, CHILD_BIT, Container, Dictionary, Entry, Graph, Kind, Limits, Partition, Type, TypeId};
use bald_ctf_validate::{usage_many, validate};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
pub struct Input {
    pub name: Vec<u8>,
    pub container: Container,
}
struct Unit {
    identity: Vec<u8>,
    dictionary: Dictionary,
    nodes: Vec<usize>,
    visibility: Vec<bool>,
    parent: Option<usize>,
    retain_identity: bool,
}
/// Merge independent CTF graphs, retaining conflicting definitions in their
/// translation units. No reference ever crosses between output children.
pub fn merge(inputs: Vec<Input>, limits: Limits) -> Result<Container> {
    merge_with_usage(inputs, limits).map(|(output, _)| output)
}
/// Merge and retain resource totals from the existing input validation pass.
pub fn merge_with_usage(inputs: Vec<Input>, limits: Limits) -> Result<(Container, bald_ctf_validate::Usage)> {
    let usage = usage_many(inputs.iter().map(|input| &input.container), limits).context("invalid CTF linker inputs")?;
    let (mut graph, mut units, model) = flatten(inputs, limits)?;
    resolve_forwards(&mut graph, &mut units, limits)?;
    let (mut partition, mut shapes) = if graph.types.iter().any(|ty| citation(&ty.kind, 0).is_some()) {
        let (part, shapes) = bald_ctf_dedup::partition_recording_shapes(&graph, limits)?;
        (part, Some(shapes))
    } else {
        (partition(&graph, limits)?, None)
    };
    let mut private;
    if let Some(shapes) = shapes.as_mut()
        && let Some(candidates) = nominal_forwards(&mut graph, &partition, shapes)?
    {
        // Linker-made forwards and aliases do not increase input accounting.
        // The output budget below still charges every emitted record and name.
        let mut references = Some(0_usize);
        for ty in &graph.types {
            ty.kind.for_each_ref(|_| references = references.and_then(|count| count.checked_add(1)));
        }
        let references = references.context("CTF pointer alias reference count overflow")?;
        let internal = Limits { max_types: graph.types.len(), max_references: references, ..limits };
        partition = bald_ctf_dedup::partition_from_shapes(&graph, internal, shapes)?;
        private = private_classes(&graph, &units, &partition);
        // Nominal citation edges can make formerly distinct recursive tags
        // equivalent. Fold their now-unambiguous forwards before emission.
        // Layout conflicts skip this extra resolver and refinement entirely.
        if candidates.iter().any(|&node| !private[partition.class_of[node]]) {
            resolve_forwards(&mut graph, &mut units, internal)?;
            partition = bald_ctf_dedup::partition(&graph, internal)?;
            private = private_classes(&graph, &units, &partition);
        }
    } else {
        private = private_classes(&graph, &units, &partition);
    }
    let mut roots = vec![false; partition.classes.len()];
    for (node, ty) in graph.types.iter().enumerate() {
        roots[partition.class_of[node]] |= ty.root;
    }
    let conflicts = binding_conflicts(&units, &partition);
    let output = emit(&graph, &units, &partition, &roots, &private, &conflicts, model, limits)?;
    validate(&output, limits).context("invalid merged CTF graph")?;
    Ok((output, usage))
}
fn flatten(inputs: Vec<Input>, limits: Limits) -> Result<(Graph, Vec<Unit>, u64)> {
    let mut graph = Graph::default();
    let mut units = Vec::new();
    let mut model = 0;
    for input in inputs {
        if input.container.model != 0 {
            ensure!(model == 0 || model == input.container.model, "incompatible CTF data models");
            model = input.container.model;
        }
        let start = units.len();
        ensure!(
            start.checked_add(input.container.entries.len()).is_some_and(|n| n <= limits.max_dictionaries),
            "too many CTF input dictionaries"
        );
        let mut bases = Vec::with_capacity(input.container.entries.len());
        let mut roots = HashMap::new();
        let mut next = graph.types.len();
        for (index, entry) in input.container.entries.iter().enumerate() {
            bases.push(next);
            ensure!(
                next.checked_add(entry.dictionary.types.len())
                    .is_some_and(|n| n <= limits.max_types && n < CHILD_BIT as usize),
                "too many CTF input types"
            );
            next += entry.dictionary.types.len();
            if entry.dictionary.parent.is_none() {
                roots.insert(entry.name.clone(), index);
            }
        }
        for (index, entry) in input.container.entries.into_iter().enumerate() {
            let mut dictionary = entry.dictionary;
            let parent = dictionary.parent.as_ref().map(|name| roots[name]);
            let identity = if !dictionary.cu_name.is_empty() {
                dictionary.cu_name.clone()
            } else if entry.name != b".ctf" {
                entry.name.clone()
            } else if !input.name.is_empty() {
                input.name.clone()
            } else {
                format!("ctf-unit-{}", units.len() + 1).into_bytes()
            };
            let retain_identity = dictionary.parent.is_some() || entry.name != b".ctf";
            let local = bases[index];
            let map = |id: TypeId| -> TypeId {
                if id.0 == 0 {
                    return id;
                }
                let base =
                    if let Some(parent) = parent.filter(|_| id.0 & CHILD_BIT == 0) { bases[parent] } else { local };
                TypeId((base + (id.0 & !CHILD_BIT) as usize) as u32)
            };
            let nodes: Vec<_> = (local..local + dictionary.types.len()).collect();
            let visibility = dictionary.types.iter().map(|ty| ty.root).collect();
            // Move types without retaining duplicate buffers and member names.
            graph.types.append(&mut dictionary.types);
            dictionary.types = Vec::new();
            for &node in &nodes {
                // GNU canonicalizes enums to int; narrow fields use slices.
                if let Kind::Enum { size, .. } = &mut graph.types[node].kind {
                    *size = 4;
                }
                graph.types[node].kind.map_refs(map);
                // Constructor names belong to bindings and members instead.
                if matches!(
                    graph.types[node].kind,
                    Kind::Function { .. }
                        | Kind::Pointer(_)
                        | Kind::Array { .. }
                        | Kind::Volatile(_)
                        | Kind::Const(_)
                        | Kind::Restrict(_)
                        | Kind::Slice { .. }
                ) {
                    graph.types[node].name.clear();
                }
            }
            for binding in
                dictionary.objects.iter_mut().chain(&mut dictionary.functions).chain(&mut dictionary.variables)
            {
                binding.ty = map(binding.ty);
            }
            units.push(Unit {
                identity,
                dictionary,
                nodes,
                visibility,
                parent: parent.map(|p| start + p),
                retain_identity,
            });
        }
    }
    Ok((graph, units, model))
}
/// Redirect forwards and remove their nodes before repartitioning. In particular,
/// do not copy a large concrete definition once for each matching forward.
fn resolve_forwards(graph: &mut Graph, units: &mut [Unit], limits: Limits) -> Result<()> {
    if !graph.types.iter().any(|ty| matches!(ty.kind, Kind::Forward { .. })) {
        return Ok(());
    }
    let aliases = forward_aliases(graph, limits)?;
    if aliases.iter().enumerate().all(|(node, &target)| node == target) {
        return Ok(());
    }
    let mut new_nodes = vec![0; graph.types.len()];
    let mut types = Vec::new();
    for (node, ty) in graph.types.iter().enumerate() {
        if aliases[node] == node {
            new_nodes[node] = types.len();
            types.push(ty.clone());
        }
    }
    for node in 0..aliases.len() {
        if aliases[node] != node {
            new_nodes[node] = new_nodes[aliases[node]];
            types[new_nodes[node]].root |= graph.types[node].root;
        }
    }
    let map = |id: TypeId| if id.0 == 0 { id } else { TypeId(new_nodes[id.0 as usize - 1] as u32 + 1) };
    for ty in &mut types {
        ty.kind.map_refs(map);
    }
    for unit in units {
        for node in &mut unit.nodes {
            *node = new_nodes[*node];
        }
        for binding in unit
            .dictionary
            .objects
            .iter_mut()
            .chain(&mut unit.dictionary.functions)
            .chain(&mut unit.dictionary.variables)
        {
            binding.ty = map(binding.ty);
        }
    }
    graph.types = types;
    Ok(())
}
// A forward can become concrete iff *all* concrete candidates for its tag
// become equivalent. Encode that condition in an ordinary bisimulation graph:
// each source node is a wrapper pointing to its shape and a marker. A concrete
// marker lists its first candidate repeatedly; a forward marker lists every
// candidate. Those markers are equivalent exactly when all candidates are.
// Sharing a representative shape avoids copying large definitions per forward.
// Refinement propagates both ambiguity and equivalence through arbitrary cycles
// in one O((N+E) log N) partition, including long chains of dependent forwards.
fn forward_aliases(graph: &Graph, limits: Limits) -> Result<Vec<usize>> {
    let mut tags: BTreeMap<(u8, Vec<u8>), Vec<usize>> = BTreeMap::new();
    for (node, ty) in graph.types.iter().enumerate() {
        if !matches!(ty.kind, Kind::Forward { .. })
            && let Some((kind, name)) = ty.tag()
        {
            tags.entry((kind, name.to_vec())).or_default().push(node);
        }
    }
    let count = graph.types.len();
    ensure!(count.checked_mul(4).is_some_and(|n| n < CHILD_BIT as usize), "CTF forward graph too large");
    let mut auxiliary = Graph { types: vec![synthetic(b"W".to_vec(), TypeId(0), vec![]); count] };
    let mut shapes = HashMap::new();
    for ty in &graph.types {
        let next = shapes.len();
        let token = *shapes.entry(ty.shape()).or_insert(next);
        let mut name = b"S".to_vec();
        name.extend_from_slice(&(token as u64).to_le_bytes());
        let mut refs = Vec::new();
        ty.kind.for_each_ref(|id| refs.push(id));
        auxiliary.types.push(synthetic(name, TypeId(0), refs));
    }
    let mut markers = HashMap::new();
    for (tag, candidates) in &tags {
        let first = TypeId(candidates[0] as u32 + 1);
        let concrete = TypeId(auxiliary.types.len() as u32 + 1);
        auxiliary.types.push(synthetic(b"M".to_vec(), TypeId(0), vec![first; candidates.len()]));
        let forward = TypeId(auxiliary.types.len() as u32 + 1);
        auxiliary.types.push(synthetic(
            b"M".to_vec(),
            TypeId(0),
            candidates.iter().map(|&node| TypeId(node as u32 + 1)).collect(),
        ));
        markers.insert(tag.clone(), (concrete, forward, candidates[0]));
    }
    for (node, ty) in graph.types.iter().enumerate() {
        let mut shape = node;
        let mut marker = TypeId(0);
        if let Some((kind, name)) = ty.tag()
            && let Some(&(concrete, forward, representative)) = markers.get(&(kind, name.to_vec()))
        {
            if matches!(ty.kind, Kind::Forward { .. }) {
                shape = representative;
                marker = forward;
            } else {
                marker = concrete;
            }
        }
        auxiliary.types[node] = synthetic(b"W".to_vec(), TypeId((count + shape) as u32 + 1), vec![marker]);
    }
    let mut references = Some(0_usize);
    for ty in &auxiliary.types {
        ty.kind.for_each_ref(|_| references = references.and_then(|n| n.checked_add(1)));
    }
    let references = references.context("CTF synthetic forward reference count overflow")?;
    let internal_limits = Limits { max_types: auxiliary.types.len(), max_references: references, ..limits };
    let equivalence = partition(&auxiliary, internal_limits)?;
    let mut aliases: Vec<_> = (0..count).collect();
    for (node, ty) in graph.types.iter().enumerate() {
        if let Kind::Forward { kind } = ty.kind
            && let Some(&(_, _, representative)) = markers.get(&(kind, ty.name.clone()))
            && equivalence.class_of[node] == equivalence.class_of[representative]
        {
            aliases[node] = representative;
        }
    }
    Ok(aliases)
}
fn synthetic(name: Vec<u8>, returns: TypeId, args: Vec<TypeId>) -> Type {
    Type { name, root: false, kind: Kind::Function { returns, args, variadic: false } }
}
// References cite conflicted struct/union tags by name, retaining the concrete
// layouts in children and a nominal forward for shared containing types.
fn citation(kind: &Kind, slot: usize) -> Option<TypeId> {
    match kind {
        Kind::Pointer(id) | Kind::Typedef(id) | Kind::Const(id) | Kind::Volatile(id) | Kind::Restrict(id) => {
            (slot == 0).then_some(*id)
        }
        Kind::Function { returns, args, .. } => {
            if slot == 0 {
                Some(*returns)
            } else {
                args.get(slot - 1).copied()
            }
        }
        Kind::Array { element, index, .. } => [*element, *index].get(slot).copied(),
        Kind::Struct { members, .. } | Kind::Union { members, .. } => members.get(slot).map(|member| member.ty),
        Kind::Slice { base, .. } => (slot == 0).then_some(*base),
        Kind::Unknown | Kind::Integer { .. } | Kind::Float { .. } | Kind::Enum { .. } | Kind::Forward { .. } => None,
    }
}
fn nominal_forwards(
    graph: &mut Graph,
    partition: &Partition,
    shapes: &mut bald_ctf_dedup::InitialShapes,
) -> Result<Option<Vec<usize>>> {
    // Only cited names need a nominal conflict index. Indexing
    // every containing type duplicates name hashing for large shared graphs.
    let mut terminals = vec![None; graph.types.len()];
    let mut needed = BTreeSet::new();
    let mut citers = vec![false; graph.types.len()];
    for (node, ty) in graph.types.iter().enumerate() {
        let mut slot = 0;
        while let Some(mut target) = citation(&ty.kind, slot) {
            slot += 1;
            let mut path = Vec::new();
            while target.0 != 0 {
                let index = target.0 as usize - 1;
                if let Some(terminal) = terminals[index] {
                    target = terminal;
                    break;
                }
                terminals[index] = Some(TypeId(0));
                path.push(index);
                if let Kind::Typedef(id) | Kind::Const(id) | Kind::Volatile(id) | Kind::Restrict(id) =
                    graph.types[index].kind
                {
                    target = id;
                } else {
                    break;
                }
            }
            for index in path {
                terminals[index] = Some(target);
            }
            if target.0 != 0
                && let Some(tag) = graph.types[target.0 as usize - 1].tag()
                && matches!(tag.0, 6 | 7)
            {
                needed.insert(tag);
                citers[node] = true;
            }
        }
    }
    if needed.is_empty() {
        return Ok(None);
    }
    let mut tags = HashMap::new();
    let mut ambiguous = BTreeSet::new();
    let mut forwards = HashMap::new();
    for (node, ty) in graph.types.iter().enumerate() {
        if let Some((kind, name)) = ty.tag()
            && needed.contains(&(kind, name))
        {
            let key = (kind, name.to_vec());
            if matches!(ty.kind, Kind::Forward { .. }) {
                forwards.entry(key).or_insert(TypeId(node as u32 + 1));
            } else if let Some((previous, _)) = tags.insert(key.clone(), (partition.class_of[node], node))
                && previous != partition.class_of[node]
            {
                ambiguous.insert(key);
            }
        }
    }
    drop(needed);
    if ambiguous.is_empty() {
        return Ok(None);
    }
    // Keep independently conflicting named containers concrete. Nominalization
    // only shares a citer whose own layout and typedef spelling agree.
    let citer_names: BTreeSet<_> = graph
        .types
        .iter()
        .zip(&citers)
        .filter_map(|(ty, &citer)| {
            (citer && !ty.name.is_empty()).then(|| (ty.tag().map_or(0, |(kind, _)| kind), ty.name.as_slice()))
        })
        .collect();
    let mut names = HashMap::new();
    let mut protected = BTreeSet::new();
    for (node, ty) in graph.types.iter().enumerate() {
        if ty.name.is_empty() || citation(&ty.kind, 0).is_none() {
            continue;
        }
        let key = (ty.tag().map_or(0, |(kind, _)| kind), ty.name.as_slice());
        if !citer_names.contains(&key) {
            continue;
        }
        if let Some(&previous) = names.get(&key) {
            let terminal = |node: usize| {
                citation(&graph.types[node].kind, 0)
                    .filter(|id| id.0 != 0)
                    .and_then(|id| terminals[id.0 as usize - 1])
                    .filter(|id| id.0 != 0)
                    .and_then(|id| graph.types[id.0 as usize - 1].tag())
            };
            if !shapes.same_local_shape(node, previous)
                || (matches!(ty.kind, Kind::Typedef(_)) && terminal(node) != terminal(previous))
            {
                protected.insert(key);
            }
        } else {
            names.insert(key, node);
        }
    }
    let protected: Vec<_> = graph
        .types
        .iter()
        .map(|ty| protected.contains(&(ty.tag().map_or(0, |(kind, _)| kind), ty.name.as_slice())))
        .collect();
    let original_count = graph.types.len();
    let mut aliases = vec![None; original_count];
    let mut changed = false;
    for node in 0..original_count {
        if !citers[node] || protected[node] {
            continue;
        }
        let mut slot = 0;
        while let Some(target) = citation(&graph.types[node].kind, slot) {
            let current_slot = slot;
            slot += 1;
            if target.0 == 0 || terminals.get(target.0 as usize - 1) == Some(&Some(TypeId(0))) {
                continue;
            }
            let mut current = target;
            let mut path = Vec::new();
            let mut replacement = loop {
                let Some(index) = current.0.checked_sub(1).map(|id| id as usize) else { break current };
                if index >= original_count {
                    break current;
                }
                if let Some(id) = aliases[index] {
                    break id;
                }
                let ty = &graph.types[index];
                if let Kind::Typedef(id) | Kind::Const(id) | Kind::Volatile(id) | Kind::Restrict(id) = ty.kind {
                    path.push(index);
                    current = id;
                    continue;
                }
                let mut id = current;
                if !matches!(ty.kind, Kind::Forward { .. })
                    && let Some((kind, name)) = ty.tag()
                    && ambiguous.contains(&(kind, name.to_vec()))
                {
                    let key = (kind, name.to_vec());
                    id = if let Some(&id) = forwards.get(&key) {
                        id
                    } else {
                        ensure!(graph.types.len() + 1 < CHILD_BIT as usize, "too many CTF pointer forwards");
                        let id = TypeId(graph.types.len() as u32 + 1);
                        graph.types.push(Type { name: key.1.clone(), root: true, kind: Kind::Forward { kind } });
                        shapes.append_unique();
                        forwards.insert(key, id);
                        id
                    };
                }
                aliases[index] = Some(id);
                break id;
            };
            for index in path.into_iter().rev() {
                let mut alias = graph.types[index].clone();
                let mut old = TypeId(0);
                alias.kind.for_each_ref(|id| old = id);
                if replacement == old {
                    replacement = TypeId(index as u32 + 1);
                } else {
                    ensure!(graph.types.len() + 1 < CHILD_BIT as usize, "too many CTF pointer aliases");
                    alias.kind.map_refs(|_| replacement);
                    replacement = TypeId(graph.types.len() as u32 + 1);
                    graph.types.push(alias);
                    shapes.append_alias(index)?;
                }
                aliases[index] = Some(replacement);
            }
            if replacement != target {
                match &mut graph.types[node].kind {
                    Kind::Pointer(id)
                    | Kind::Typedef(id)
                    | Kind::Const(id)
                    | Kind::Volatile(id)
                    | Kind::Restrict(id) => *id = replacement,
                    Kind::Function { returns, args, .. } => {
                        if current_slot == 0 {
                            *returns = replacement;
                        } else {
                            args[current_slot - 1] = replacement;
                        }
                    }
                    Kind::Array { element, index, .. } => {
                        if current_slot == 0 {
                            *element = replacement;
                        } else {
                            *index = replacement;
                        }
                    }
                    Kind::Struct { members, .. } | Kind::Union { members, .. } => {
                        members[current_slot].ty = replacement
                    }
                    Kind::Slice { base, .. } => *base = replacement,
                    Kind::Unknown
                    | Kind::Integer { .. }
                    | Kind::Float { .. }
                    | Kind::Enum { .. }
                    | Kind::Forward { .. } => unreachable!(),
                }
                changed = true;
            }
        }
    }
    Ok(changed.then(|| ambiguous.iter().filter(|tag| forwards.contains_key(*tag)).map(|tag| tags[tag].1).collect()))
}
// CTF puts struct, union, enum tags in three distinct namespaces. Other named
// types share a fourth namespace. Enumerators share the ordinary namespace.
fn private_classes(graph: &Graph, units: &[Unit], partition: &Partition) -> Vec<bool> {
    let count = partition.classes.len();
    let mut private = vec![false; count];
    let mut names: HashMap<(u8, Vec<u8>), usize> = HashMap::new();
    let mut ordinary: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut reverse = vec![Vec::new(); count];
    let mut enums = Vec::new();
    for (class, members) in partition.classes.iter().enumerate() {
        let ty = &graph.types[members[0]];
        if !ty.name.is_empty() && !matches!(ty.kind, Kind::Forward { .. }) {
            let namespace = ty.tag().map_or(0, |(kind, _)| kind);
            let key = (namespace, ty.name.clone());
            if let Some(&other) = names.get(&key) {
                if namespace == 0 {
                    ordinary.entry(ty.name.clone()).or_insert_with(|| vec![other]).push(class);
                } else {
                    private[other] = true;
                    private[class] = true;
                }
            } else {
                names.insert(key, class);
            }
        }
        if matches!(ty.kind, Kind::Enum { .. }) {
            enums.push(class);
        }
        ty.kind.for_each_ref(|id| {
            if id.0 != 0 {
                let target = partition.class_of[id.0 as usize - 1];
                reverse[target].push(class);
            }
        });
    }
    if !ordinary.is_empty() {
        // Count original source records, never linker-made nominal aliases.
        let mut frequency = vec![0usize; count];
        for unit in units {
            for &node in &unit.nodes {
                frequency[partition.class_of[node]] += 1;
            }
        }
        for (name, classes) in ordinary {
            let mut winner = classes[0];
            for &class in &classes[1..] {
                if frequency[class] > frequency[winner] {
                    winner = class;
                }
            }
            for class in classes {
                if class != winner
                    && !nominal_typedef_pair(graph, partition.classes[winner][0], partition.classes[class][0])
                {
                    private[class] = true;
                }
            }
            names.insert((0, name), winner);
        }
    }
    propagate_private(&mut private, &reverse);
    // Only the later colliding enum moves to a child. A previously private
    // enum cannot claim an enumerator in the shared dictionary.
    let mut enum_conflict = false;
    for class in enums {
        if private[class] {
            continue;
        }
        if let Kind::Enum { values, .. } = &graph.types[partition.classes[class][0]].kind {
            if values.iter().any(|value| names.get(&(0, value.name.clone())).is_some_and(|&old| old != class)) {
                private[class] = true;
                enum_conflict = true;
            } else {
                for value in values {
                    names.insert((0, value.name.clone()), class);
                }
            }
        }
    }
    if enum_conflict {
        propagate_private(&mut private, &reverse);
    }
    private
}
fn propagate_private(private: &mut [bool], reverse: &[Vec<usize>]) {
    let mut queue: VecDeque<_> = (0..private.len()).filter(|&class| private[class]).collect();
    while let Some(class) = queue.pop_front() {
        for &dependent in &reverse[class] {
            if !private[dependent] {
                private[dependent] = true;
                queue.push_back(dependent);
            }
        }
    }
}
// A parent typedef to a forward can be shadowed by the same typedef to
// that tag's concrete child definition, just as the tag itself can be.
fn nominal_typedef_pair(graph: &Graph, a: usize, b: usize) -> bool {
    if !matches!(graph.types[a].kind, Kind::Typedef(_)) || !matches!(graph.types[b].kind, Kind::Typedef(_)) {
        return false;
    }
    let terminal = |mut index: usize| {
        while let Kind::Typedef(id) | Kind::Const(id) | Kind::Volatile(id) | Kind::Restrict(id) =
            graph.types[index].kind
        {
            if id.0 == 0 {
                break;
            }
            index = id.0 as usize - 1;
        }
        index
    };
    let a = &graph.types[terminal(a)];
    let b = &graph.types[terminal(b)];
    (matches!(a.kind, Kind::Forward { .. }) || matches!(b.kind, Kind::Forward { .. }))
        && a.tag().is_some()
        && a.tag() == b.tag()
}
type BindingShape = (u8, Option<usize>);
fn binding_class(binding: &Binding, partition: &Partition) -> Option<usize> {
    (binding.ty.0 != 0).then(|| partition.class_of[binding.ty.0 as usize - 1])
}
fn binding_conflicts(units: &[Unit], partition: &Partition) -> BTreeMap<Vec<u8>, BindingShape> {
    let mut seen: HashMap<Vec<u8>, BindingShape> = HashMap::new();
    let mut conflicts = BTreeMap::new();
    for unit in units {
        for (kind, bindings) in
            [(0, &unit.dictionary.objects), (1, &unit.dictionary.functions), (0, &unit.dictionary.variables)]
        {
            for binding in bindings {
                let shape = (kind, binding_class(binding, partition));
                let first = *seen.entry(binding.name.clone()).or_insert(shape);
                if first != shape {
                    conflicts.insert(binding.name.clone(), first);
                }
            }
        }
    }
    conflicts
}
#[allow(clippy::too_many_arguments)]
fn emit(
    graph: &Graph,
    units: &[Unit],
    partition: &Partition,
    roots: &[bool],
    private: &[bool],
    conflicts: &BTreeMap<Vec<u8>, BindingShape>,
    model: u64,
    limits: Limits,
) -> Result<Container> {
    let costs: Vec<_> = partition.classes.iter().map(|members| Cost::of(&graph.types[members[0]])).collect();
    let mut budget = Cost::default();
    let mut parent = Dictionary::default();
    if let Some(unit) = units.first() {
        parent.endian = unit.dictionary.endian;
        if units.len() == 1 {
            parent.cu_name = unit.dictionary.cu_name.clone();
        }
    }
    let mut parent_ids = vec![TypeId(0); partition.classes.len()];
    for (class, members) in partition.classes.iter().enumerate() {
        if !private[class] {
            budget.add(costs[class], limits)?;
            parent_ids[class] = TypeId(parent.types.len() as u32 + 1);
            let mut ty = graph.types[members[0]].clone();
            ty.root = roots[class];
            parent.types.push(ty);
        }
    }
    for ty in &mut parent.types {
        ty.kind.map_refs(|id| output_id(id, partition, &parent_ids));
    }
    let mut output = Container { model, entries: Vec::new() };
    let mut used_names = BTreeSet::from([b".ctf".to_vec()]);
    let mut next_suffix = HashMap::new();
    let mut shared_bindings: [BTreeMap<Vec<u8>, TypeId>; 3] = std::array::from_fn(|_| BTreeMap::new());
    let unit_classes = unit_classes(units, partition, private, &parent_ids);
    for (unit_index, unit) in units.iter().enumerate() {
        let classes = &unit_classes[unit_index];
        let inherited = unit.parent.map(|index| &unit_classes[index]);
        let shadowing: BTreeSet<_> = if inherited.is_some() {
            classes
                .visible
                .iter()
                .filter_map(|&class| {
                    let ty = &graph.types[partition.classes[class][0]];
                    (!ty.name.is_empty()).then(|| (ty.tag().map_or(0, |(kind, _)| kind), ty.name.clone()))
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut local = Vec::new();
        let mut local_ids = HashMap::new();
        let labeled = !unit.dictionary.labels.is_empty();
        // First source occurrence order preserves the prefix represented by
        // local labels, even when several source IDs become one type.
        for &node in &unit.nodes {
            let class = partition.class_of[node];
            if (private[class] || labeled) && !local_ids.contains_key(&class) {
                let id = TypeId((local.len() as u32 + 1) | CHILD_BIT);
                local_ids.insert(class, id);
                local.push(class);
            }
        }
        if let Some(ancestor) = inherited {
            for &class in &ancestor.private {
                let ty = &graph.types[partition.classes[class][0]];
                if labeled || !shadowing.contains(&(ty.tag().map_or(0, |(kind, _)| kind), ty.name.clone())) {
                    add_private(class, private, &mut local, &mut local_ids);
                }
            }
        }
        // A source child can reference a private type in its former parent.
        // Copy the complete reachable private closure into this output child.
        let mut cursor = 0;
        while cursor < local.len() {
            let class = local[cursor];
            graph.types[partition.classes[class][0]].kind.for_each_ref(|id| {
                if id.0 != 0 {
                    add_private(partition.class_of[id.0 as usize - 1], private, &mut local, &mut local_ids);
                }
            });
            cursor += 1;
        }
        for binding in
            unit.dictionary.objects.iter().chain(&unit.dictionary.functions).chain(&unit.dictionary.variables)
        {
            if let Some(class) = binding_class(binding, partition) {
                add_private(class, private, &mut local, &mut local_ids);
            }
        }
        // Binding-only references can add a new private dependency closure.
        while cursor < local.len() {
            let class = local[cursor];
            graph.types[partition.classes[class][0]].kind.for_each_ref(|id| {
                if id.0 != 0 {
                    add_private(partition.class_of[id.0 as usize - 1], private, &mut local, &mut local_ids);
                }
            });
            cursor += 1;
        }
        let map = |id: TypeId| -> TypeId {
            if id.0 == 0 {
                id
            } else {
                let class = partition.class_of[id.0 as usize - 1];
                local_ids.get(&class).copied().unwrap_or(parent_ids[class])
            }
        };
        let mut child = Dictionary {
            endian: unit.dictionary.endian,
            parent: Some(b".ctf".to_vec()),
            cu_name: if unit.dictionary.cu_name.is_empty() {
                unit.identity.clone()
            } else {
                unit.dictionary.cu_name.clone()
            },
            ..Dictionary::default()
        };
        for class in local {
            budget.add(costs[class], limits)?;
            let mut ty = graph.types[partition.classes[class][0]].clone();
            ty.root = classes.visible.contains(&class)
                || inherited.is_some_and(|parent| parent.visible.contains(&class))
                    && !shadowing.contains(&(ty.tag().map_or(0, |(kind, _)| kind), ty.name.clone()));
            ty.kind.map_refs(map);
            child.types.push(ty);
        }
        for (kind, bindings) in
            [&unit.dictionary.objects, &unit.dictionary.functions, &unit.dictionary.variables].into_iter().enumerate()
        {
            let target = match kind {
                0 => &mut child.objects,
                1 => &mut child.functions,
                2 => &mut child.variables,
                _ => unreachable!(),
            };
            for binding in bindings {
                let class = binding_class(binding, partition);
                let binding_private = class.is_some_and(|class| private[class]);
                let shape = (u8::from(kind == 1), class);
                if binding_private || conflicts.get(&binding.name).is_some_and(|first| *first != shape) {
                    target.push(Binding { name: binding.name.clone(), ty: map(binding.ty) });
                } else {
                    shared_bindings[kind].insert(binding.name.clone(), output_id(binding.ty, partition, &parent_ids));
                }
            }
            target.sort_by(|a, b| a.name.cmp(&b.name).then(a.ty.0.cmp(&b.ty.0)));
            target.dedup();
        }
        remap_labels(unit, &unit_classes, partition, &local_ids, &mut child)?;
        if !child.types.is_empty()
            || !child.objects.is_empty()
            || !child.functions.is_empty()
            || !child.variables.is_empty()
            || !child.labels.is_empty()
            || unit.retain_identity
        {
            ensure!(output.entries.len() + 1 < limits.max_dictionaries, "too many CTF output dictionaries");
            let name = unique_name(&unit.identity, &mut used_names, &mut next_suffix);
            output.entries.push(Entry { name, dictionary: child });
        }
    }
    let [objects, functions, variables] = shared_bindings;
    parent.objects = objects.into_iter().map(|(name, ty)| Binding { name, ty }).collect();
    parent.functions = functions.into_iter().map(|(name, ty)| Binding { name, ty }).collect();
    parent.variables = variables.into_iter().map(|(name, ty)| Binding { name, ty }).collect();
    output.entries.insert(0, Entry { name: b".ctf".to_vec(), dictionary: parent });
    prune_redundant_variables(&mut output);
    Ok(output)
}
// Cache a former parent's classes once. Empty children of a large shared
// parent must not repeatedly scan or clone its complete type/visibility table.
struct UnitClasses {
    visible: BTreeSet<usize>,
    private: Vec<usize>,
    shared_prefix: Vec<u32>,
    private_prefix: Vec<usize>,
}
fn unit_classes(units: &[Unit], partition: &Partition, private: &[bool], parent_ids: &[TypeId]) -> Vec<UnitClasses> {
    units
        .iter()
        .map(|unit| {
            let mut classes = UnitClasses {
                visible: BTreeSet::new(),
                private: Vec::new(),
                shared_prefix: vec![0],
                private_prefix: vec![0],
            };
            let mut seen = BTreeSet::new();
            for (&node, &root) in unit.nodes.iter().zip(&unit.visibility) {
                let class = partition.class_of[node];
                if root {
                    classes.visible.insert(class);
                }
                if private[class] && seen.insert(class) {
                    classes.private.push(class);
                }
                classes.shared_prefix.push(classes.shared_prefix.last().copied().unwrap_or(0).max(parent_ids[class].0));
                classes.private_prefix.push(classes.private.len());
            }
            classes
        })
        .collect()
}
// GCC can describe an ELF symbol both in the indexed symbol table and the
// variable table. Keep variable records that add information, and remove exact
// duplicates of an object/function binding, as GNU linking does.
fn prune_redundant_variables(output: &mut Container) {
    let (parent, children) = output.entries.split_at_mut(1);
    let parent = &mut parent[0].dictionary;
    let symbols: BTreeSet<_> =
        parent.objects.iter().chain(&parent.functions).map(|binding| (binding.name.as_slice(), binding.ty.0)).collect();
    parent.variables.retain(|binding| !symbols.contains(&(binding.name.as_slice(), binding.ty.0)));
    for entry in children {
        let child = &mut entry.dictionary;
        let local: BTreeSet<_> = child
            .objects
            .iter()
            .chain(&child.functions)
            .map(|binding| (binding.name.as_slice(), binding.ty.0))
            .collect();
        child.variables.retain(|binding| {
            let key = (binding.name.as_slice(), binding.ty.0);
            !local.contains(&key) && !symbols.contains(&key)
        });
    }
}
fn add_private(class: usize, private: &[bool], local: &mut Vec<usize>, ids: &mut HashMap<usize, TypeId>) {
    if private[class] && !ids.contains_key(&class) {
        ids.insert(class, TypeId((local.len() as u32 + 1) | CHILD_BIT));
        local.push(class);
    }
}
fn output_id(id: TypeId, partition: &Partition, ids: &[TypeId]) -> TypeId {
    if id.0 == 0 { id } else { ids[partition.class_of[id.0 as usize - 1]] }
}
fn remap_labels(
    unit: &Unit,
    units: &[UnitClasses],
    partition: &Partition,
    local: &HashMap<usize, TypeId>,
    child: &mut Dictionary,
) -> Result<()> {
    if unit.dictionary.labels.is_empty() {
        return Ok(());
    }
    let mut local_prefix = Vec::with_capacity(unit.nodes.len() + 1);
    local_prefix.push(0);
    for &node in &unit.nodes {
        let id = local.get(&partition.class_of[node]).copied().unwrap_or(TypeId(0));
        local_prefix.push(local_prefix.last().copied().unwrap_or(0).max(id.0));
    }
    let mut inherited_private_prefix = vec![0_u32];
    if let Some(parent) = unit.parent {
        for class in &units[parent].private {
            let id = local.get(class).context("CTF label parent class unavailable")?;
            inherited_private_prefix.push(inherited_private_prefix.last().copied().unwrap_or(0).max(id.0));
        }
    }
    for label in &unit.dictionary.labels {
        let mut label = label.clone();
        let index = (label.last_type.0 & !CHILD_BIT) as usize;
        if index == 0 {
            label.last_type = TypeId(0);
        } else if unit.parent.is_none() || label.last_type.0 & CHILD_BIT != 0 {
            label.last_type = TypeId(*local_prefix.get(index).context("CTF label outside local type range")?);
        } else {
            let ancestor = &units[unit.parent.context("CTF label parent missing")?];
            let shared = *ancestor.shared_prefix.get(index).context("CTF label outside parent type range")?;
            let private_count = *ancestor.private_prefix.get(index).context("CTF label outside parent type range")?;
            label.last_type = TypeId(shared.max(inherited_private_prefix[private_count]));
        }
        child.labels.push(label);
    }
    Ok(())
}
fn unique_name(base: &[u8], used: &mut BTreeSet<Vec<u8>>, next: &mut HashMap<Vec<u8>, usize>) -> Vec<u8> {
    if !base.is_empty() && used.insert(base.to_vec()) {
        return base.to_vec();
    }
    let base = if base.is_empty() { b"ctf-unit".as_slice() } else { base };
    let suffix = next.entry(base.to_vec()).or_insert(2);
    loop {
        let mut candidate = base.to_vec();
        candidate.extend_from_slice(format!("#{suffix}").as_bytes());
        *suffix += 1;
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
}
// Bound expanding private closures before cloning their owned records. The final
// validator charges all exact wire records as well; these are safe lower bounds.
#[derive(Clone, Copy, Default)]
struct Cost {
    types: usize,
    references: usize,
    strings: usize,
    bytes: usize,
}
impl Cost {
    fn of(ty: &Type) -> Self {
        let mut references = 0;
        ty.kind.for_each_ref(|_| references += 1);
        let mut strings = ty.name.len() + 1;
        match &ty.kind {
            Kind::Struct { members, .. } | Kind::Union { members, .. } => {
                strings += members.iter().map(|m| m.name.len() + 1).sum::<usize>();
            }
            Kind::Enum { values, .. } => {
                strings += values.iter().map(|v| v.name.len() + 1).sum::<usize>();
            }
            Kind::Unknown
            | Kind::Integer { .. }
            | Kind::Float { .. }
            | Kind::Pointer(_)
            | Kind::Array { .. }
            | Kind::Function { .. }
            | Kind::Forward { .. }
            | Kind::Typedef(_)
            | Kind::Volatile(_)
            | Kind::Const(_)
            | Kind::Restrict(_)
            | Kind::Slice { .. } => {}
        }
        Self { types: 1, references, strings, bytes: 12 + strings }
    }
    fn add(&mut self, cost: Self, limits: Limits) -> Result<()> {
        for (total, amount, limit, name) in [
            (&mut self.types, cost.types, limits.max_types, "types"),
            (&mut self.references, cost.references, limits.max_references, "references"),
            (&mut self.strings, cost.strings, limits.max_strings, "string bytes"),
            (&mut self.bytes, cost.bytes, limits.max_bytes, "bytes"),
        ] {
            *total = total.checked_add(amount).with_context(|| format!("CTF output {name} overflow"))?;
            ensure!(*total <= limit, "CTF output {name} limit exceeded");
        }
        Ok(())
    }
}
