//! Replay native/IR archive discovery using cached symbol metadata.
use anyhow::Result;
use bald_llvm_lto::Session;
use bald_llvm_lto::native::NativeInput;
use bald_macho_load_types::{LoadedState, macho_archive_symbols};
use rustc_hash::{FxHashMap, FxHashSet};

struct Node<'a, 'link> {
    module: Option<&'a NativeInput<'link>>,
    data: usize,
    position: (usize, usize),
    eager: bool,
    forced: bool,
    definitions: Vec<&'a [u8]>,
    references: Vec<&'a [u8]>,
}

/// Ordinary eager-prefix/archive-suffix links need no additional ordering replay.
pub fn interleaved(state: &LoadedState<'_>) -> bool {
    let Some(order) = &state.input_order else {
        return false;
    };
    let last = state
        .bitcode
        .iter()
        .map(|input| input.bytes().as_ptr() as usize)
        .chain(state.objects.iter().map(|object| object.data.as_ptr() as usize))
        .filter_map(|data| order.get(&data).map(|p| p.0))
        .max();
    let Some(last) = last else {
        return false;
    };
    state
        .bitcode_members
        .iter()
        .map(|(_, input)| input.bytes())
        .chain(state.archive_members.iter().map(|member| match member {
            bald_macho_load_types::ArchiveMember::Lazy { data, .. } => *data,
            bald_macho_load_types::ArchiveMember::Parsed(object) => object.data,
        }))
        .any(|data| order.get(&(data.as_ptr() as usize)).is_some_and(|p| p.0 < last))
}

pub fn indices<'a, 'link>(
    state: &'a LoadedState<'link>,
    session: &Session,
    eager: &FxHashSet<usize>,
    roots: &[&'a [u8]],
    objc: bool,
    mut ranks: Option<&mut FxHashMap<usize, usize>>,
) -> Result<Vec<&'a NativeInput<'link>>> {
    let position = |data: &[u8]| {
        state
            .input_order
            .as_ref()
            .and_then(|order| order.get(&(data.as_ptr() as usize)))
            .copied()
            .unwrap_or((usize::MAX, data.as_ptr() as usize))
    };
    let mut nodes = Vec::new();
    for module in &state.bitcode {
        let mut node = Node {
            module: Some(module),
            data: module.bytes().as_ptr() as usize,
            position: position(module.bytes()),
            eager: eager.contains(&(module.bytes().as_ptr() as usize)),
            forced: false,
            definitions: Vec::new(),
            references: Vec::new(),
        };
        for (name, flags) in &module.metadata(session)?.symbols {
            if matches!(flags & 0x700, 0x400 | 0x500) {
                node.references.push(name.as_slice());
            } else {
                node.definitions.push(name.as_slice());
            }
        }
        if objc && !node.eager {
            node.forced = node.definitions.iter().any(|name| name.starts_with(b"_OBJC_CLASS_$_"))
                || session.has_objc(module.bytes())?;
        }
        nodes.push(node);
    }
    for object in &state.objects {
        let symbols = macho_archive_symbols(object);
        nodes.push(Node {
            module: None,
            data: object.data.as_ptr() as usize,
            position: position(object.data),
            eager: eager.contains(&(object.data.as_ptr() as usize)) || position(object.data).0 == usize::MAX,
            forced: false,
            definitions: symbols.defined.into_iter().map(|name| name.bytes).collect(),
            references: symbols.undefined.into_iter().map(|name| name.bytes).collect(),
        });
    }
    // Physical archive order is retained within each original input argument.
    nodes.sort_by_key(|node| node.position);
    let mut providers = FxHashMap::default();
    let mut definitions = FxHashSet::default();
    let mut pending: FxHashSet<&[u8]> = roots.iter().copied().collect();
    let mut loaded = vec![false; nodes.len()];
    let mut result = Vec::with_capacity(state.bitcode.len());
    let mut begin = 0;
    while begin < nodes.len() {
        let mut end = begin + 1;
        while end < nodes.len() && nodes[end].position.0 == nodes[begin].position.0 {
            end += 1;
        }
        for index in begin..end {
            if !nodes[index].eager {
                for &name in &nodes[index].definitions {
                    providers.entry(name).or_insert(index);
                }
            }
            if nodes[index].eager
                || nodes[index].forced
                || nodes[index].definitions.iter().any(|name| pending.contains(name))
            {
                load(index, &nodes, &providers, &mut definitions, &mut pending, &mut loaded, &mut result, &mut ranks);
            }
        }
        begin = end;
    }
    // Keep every selected module even if weak-definition selection removed the
    // reference that originally brought it in. This is also stable for cycles.
    for (index, node) in nodes.iter().enumerate() {
        if !loaded[index]
            && let Some(module) = node.module
        {
            result.push(module);
        }
    }
    Ok(result)
}

#[expect(clippy::too_many_arguments, reason = "the recursive load threads the walk's shared state explicitly")]
fn load<'a, 'link>(
    index: usize,
    nodes: &[Node<'a, 'link>],
    providers: &FxHashMap<&[u8], usize>,
    definitions: &mut FxHashSet<&'a [u8]>,
    pending: &mut FxHashSet<&'a [u8]>,
    loaded: &mut [bool],
    result: &mut Vec<&'a NativeInput<'link>>,
    ranks: &mut Option<&mut FxHashMap<usize, usize>>,
) {
    enum Task<'a> {
        Load(usize),
        Reference(&'a [u8]),
        Finish(usize),
    }
    let mut tasks = vec![Task::Load(index)];
    while let Some(task) = tasks.pop() {
        match task {
            Task::Finish(index) => {
                if let Some(module) = nodes[index].module {
                    result.push(module);
                }
            }
            Task::Reference(name) => {
                if !definitions.contains(name) {
                    if let Some(&provider) = providers.get(name) {
                        tasks.push(Task::Load(provider));
                    } else {
                        pending.insert(name);
                    }
                }
            }
            Task::Load(index) => {
                if std::mem::replace(&mut loaded[index], true) {
                    continue;
                }
                let node = &nodes[index];
                if let Some(ranks) = ranks {
                    let rank = ranks.len();
                    ranks.insert(node.data, rank);
                }
                tasks.push(Task::Finish(index));
                for &name in &node.definitions {
                    definitions.insert(name);
                    pending.remove(name);
                }
                tasks.extend(node.references.iter().rev().copied().map(Task::Reference));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eager_prefix_keeps_the_ordinary_lto_fast_path() {
        let main = [1u8];
        let member = [2u8];
        let mut state = LoadedState::default();
        state.bitcode.push(NativeInput::named(&main, "main.bc".to_owned()));
        state
            .bitcode_members
            .push(("lib.a(member.bc)".to_owned(), NativeInput::named(&member, "member.bc".to_owned())));
        state.input_order = Some(Box::new(FxHashMap::from_iter([
            (main.as_ptr() as usize, (0, 0)),
            (member.as_ptr() as usize, (1, 0)),
        ])));
        assert!(!interleaved(&state));
        state.input_order.as_mut().unwrap().insert(main.as_ptr() as usize, (2, 0));
        assert!(interleaved(&state));
    }

    #[test]
    fn first_read_rank_precedes_a_recursively_requested_earlier_archive_member() {
        let nodes = [
            Node {
                module: None,
                data: 10,
                position: (0, 0),
                eager: false,
                forced: false,
                definitions: vec![b"use_a".as_slice(), b"pick".as_slice()],
                references: vec![],
            },
            Node {
                module: None,
                data: 20,
                position: (1, 0),
                eager: true,
                forced: false,
                definitions: vec![b"use_b".as_slice(), b"pick".as_slice()],
                references: vec![b"use_a".as_slice()],
            },
        ];
        let providers = FxHashMap::from_iter([(b"use_a".as_slice(), 0)]);
        let mut definitions = FxHashSet::default();
        let mut pending = FxHashSet::default();
        let mut loaded = vec![false; 2];
        let mut result = Vec::new();
        let mut ranks = FxHashMap::default();
        load(1, &nodes, &providers, &mut definitions, &mut pending, &mut loaded, &mut result, &mut Some(&mut ranks));
        assert_eq!(ranks[&20], 0, "the requesting input publishes its definitions before its lazy dependency");
        assert_eq!(ranks[&10], 1);
        assert_eq!(loaded, [true, true]);
    }
}
