use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher, RandomState};

use bald_ctf_types::{Enumerator, Graph, Kind, Limits, Member, Partition, Type, TypeId};

use crate::{partition, partition_with_hasher};

fn ty(kind: Kind) -> Type {
    Type { name: Vec::new(), root: false, kind }
}

fn integer(encoding: u32) -> Type {
    ty(Kind::Integer { size: 4, encoding })
}

fn run(types: Vec<Type>) -> Partition {
    partition(&Graph { types }, Limits::default()).unwrap()
}

fn structure(targets: &[u32]) -> Type {
    ty(Kind::Struct {
        size: targets.len() as u64 * 8,
        members: targets
            .iter()
            .enumerate()
            .map(|(i, &id)| Member { name: vec![b'a' + i as u8], ty: TypeId(id), offset: i as u64 * 64 })
            .collect(),
    })
}

#[test]
fn empty_and_canonical_first_occurrence() {
    assert!(run(Vec::new()).classes.is_empty());
    let result = run(vec![integer(1), integer(2), integer(1), integer(3), integer(2)]);
    assert_eq!(result.class_of, [0, 1, 0, 2, 1]);
    assert_eq!(result.classes, [vec![0, 2], vec![1, 4], vec![3]]);
}

#[test]
fn root_visibility_does_not_change_recursive_equivalence() {
    let mut rooted = structure(&[1]);
    rooted.root = true;
    assert_eq!(run(vec![rooted, structure(&[2])]).classes, [vec![0, 1]]);
}

#[test]
fn cycles_are_compared_by_complete_unfolded_structure() {
    // A self-cycle and a two-node cycle all describe the same recursive type.
    let result = run(vec![
        ty(Kind::Pointer(TypeId(1))),
        ty(Kind::Pointer(TypeId(3))),
        ty(Kind::Pointer(TypeId(2))),
        ty(Kind::Const(TypeId(5))),
        ty(Kind::Pointer(TypeId(4))),
        ty(Kind::Const(TypeId(7))),
        ty(Kind::Pointer(TypeId(6))),
    ]);
    assert_eq!(result.classes, [vec![0, 1, 2], vec![3, 5], vec![4, 6]]);
}

#[test]
fn symmetric_branching_and_delayed_difference() {
    let result = run(vec![
        structure(&[2, 3]),
        structure(&[1, 3]),
        structure(&[1, 2]),
        structure(&[5, 6]),
        structure(&[4, 6]),
        structure(&[4, 5]),
        structure(&[8, 9]),
        structure(&[7, 9]),
        structure(&[7, 10]),
        integer(1),
    ]);
    assert_eq!(result.classes[0], [0, 1, 2, 3, 4, 5]);
    assert_eq!(result.classes.len(), 4);
    assert_ne!(result.class_of[6], result.class_of[8]);
}

#[test]
fn reference_slots_member_offsets_names_and_order_are_significant() {
    let original = structure(&[1, 2]);
    let mut offset = original.clone();
    let mut name = original.clone();
    let mut order = original.clone();
    if let Kind::Struct { members, .. } = &mut offset.kind {
        members[1].offset += 1;
    }
    if let Kind::Struct { members, .. } = &mut name.kind {
        members[1].name.push(b'z');
    }
    if let Kind::Struct { members, .. } = &mut order.kind {
        members.swap(0, 1);
    }
    let result = run(vec![integer(1), integer(2), original, structure(&[2, 1]), offset, name, order]);
    assert_eq!(result.classes.len(), 7);
}

#[test]
fn arrays_and_function_arguments_keep_slot_identity() {
    let result = run(vec![
        integer(1),
        integer(2),
        ty(Kind::Array { element: TypeId(1), index: TypeId(2), count: 4 }),
        ty(Kind::Array { element: TypeId(2), index: TypeId(1), count: 4 }),
        ty(Kind::Function { returns: TypeId(1), args: vec![TypeId(1), TypeId(2)], variadic: false }),
        ty(Kind::Function { returns: TypeId(1), args: vec![TypeId(2), TypeId(1)], variadic: false }),
        ty(Kind::Function { returns: TypeId(1), args: vec![TypeId(1), TypeId(2)], variadic: true }),
    ]);
    assert_eq!(result.classes.len(), 7);
}

#[test]
fn void_qualifiers_and_forwards_are_distinct() {
    let result = run(vec![
        integer(1),
        ty(Kind::Pointer(TypeId(0))),
        ty(Kind::Pointer(TypeId(1))),
        ty(Kind::Const(TypeId(1))),
        ty(Kind::Volatile(TypeId(1))),
        ty(Kind::Restrict(TypeId(1))),
        ty(Kind::Typedef(TypeId(1))),
        ty(Kind::Forward { kind: 6 }),
        structure(&[]),
        ty(Kind::Slice { base: TypeId(1), size: 1, offset: 0, bits: 8 }),
        ty(Kind::Slice { base: TypeId(1), size: 1, offset: 1, bits: 8 }),
    ]);
    assert_eq!(result.classes.len(), 11);
}

#[test]
fn encoding_type_names_sizes_and_enumerators_are_significant() {
    let mut named = integer(1);
    named.name = b"int".to_vec();
    let result = run(vec![
        integer(1),
        integer(2),
        named,
        ty(Kind::Integer { size: 8, encoding: 1 }),
        ty(Kind::Float { size: 4, encoding: 1 }),
        ty(Kind::Enum { size: 4, values: vec![Enumerator { name: b"A".to_vec(), value: 1 }] }),
        ty(Kind::Enum { size: 4, values: vec![Enumerator { name: b"A".to_vec(), value: 2 }] }),
        ty(Kind::Enum { size: 4, values: vec![Enumerator { name: b"B".to_vec(), value: 1 }] }),
    ]);
    assert_eq!(result.classes.len(), 8);
}

#[derive(Default)]
struct CollisionHasher;

impl Hasher for CollisionHasher {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, _bytes: &[u8]) {}
}

#[test]
fn hash_collisions_never_establish_equality() {
    let graph = Graph {
        types: vec![
            integer(1),
            integer(2),
            integer(1),
            ty(Kind::Pointer(TypeId(1))),
            ty(Kind::Pointer(TypeId(2))),
            ty(Kind::Pointer(TypeId(3))),
        ],
    };
    let (result, _) =
        partition_with_hasher(&graph, Limits::default(), BuildHasherDefault::<CollisionHasher>::default()).unwrap();
    assert_eq!(result.classes, [vec![0, 2], vec![1], vec![3, 5], vec![4]]);
}

#[test]
fn limits_and_out_of_range_references_fail() {
    let graph = Graph { types: vec![ty(Kind::Pointer(TypeId(2)))] };
    assert!(partition(&graph, Limits::default()).unwrap_err().to_string().contains("invalid reference"));
    let graph = Graph { types: vec![ty(Kind::Pointer(TypeId(0)))] };
    let mut limits = Limits { max_types: 0, ..Limits::default() };
    assert!(partition(&graph, limits).is_err());
    limits.max_types = 1;
    limits.max_references = 0;
    assert!(partition(&graph, limits).unwrap_err().to_string().contains("reference limit"));
    limits.max_references = 1;
    assert!(partition(&graph, limits).is_ok());
}

#[test]
fn deep_duplicate_chains_are_stack_safe_and_have_linear_edge_work() {
    let depth = 50_000u32;
    let mut types = vec![integer(1)];
    for _ in 0..2 {
        let mut previous = 1;
        for _ in 0..depth {
            types.push(ty(Kind::Pointer(TypeId(previous))));
            previous = types.len() as u32;
        }
    }
    let (result, visits) = partition_with_hasher(&Graph { types }, Limits::default(), RandomState::new()).unwrap();
    assert_eq!(result.classes.len(), depth as usize + 1);
    for (i, class) in result.classes.iter().enumerate().skip(1) {
        assert_eq!(class, &[i, i + depth as usize]);
    }
    assert!(visits < depth as usize * 8, "unexpected edge work: {visits}");
}

// A deliberately simple full-graph fixed-point oracle, used only on small
// random graphs to exercise splitter queue replacement and self-splitting.
fn oracle(graph: &Graph) -> Vec<usize> {
    let mut classes = vec![0; graph.types.len()];
    loop {
        let mut shapes = HashMap::new();
        let mut next = Vec::new();
        for ty in &graph.types {
            let mut refs = Vec::new();
            ty.kind.for_each_ref(|id| refs.push(if id.0 == 0 { None } else { Some(classes[id.0 as usize - 1]) }));
            let size = shapes.len();
            next.push(*shapes.entry((ty.shape(), refs)).or_insert(size));
        }
        if next == classes {
            return classes;
        }
        classes = next;
    }
}

#[test]
fn randomized_graphs_agree_with_exact_fixed_point_oracle() {
    let mut random = 41u64;
    let mut draw = |max: u32| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random % u64::from(max)) as u32
    };
    for _ in 0..400 {
        let n = draw(45) + 1;
        let mut types = Vec::new();
        for _ in 0..n {
            let a = TypeId(draw(n + 1));
            let b = TypeId(draw(n + 1));
            types.push(match draw(9) {
                0 => integer(draw(3)),
                1 | 2 => ty(Kind::Pointer(a)),
                3 => ty(Kind::Const(a)),
                4 => ty(Kind::Array { element: a, index: b, count: 3 }),
                5 => ty(Kind::Function { returns: a, args: vec![b], variadic: false }),
                6 | 7 => structure(&[a.0, b.0]),
                _ => ty(Kind::Typedef(a)),
            });
        }
        let graph = Graph { types };
        let expected = oracle(&graph);
        for _ in 0..3 {
            let result = partition(&graph, Limits::default()).unwrap();
            assert_eq!(result.class_of, expected);
        }
    }
}

#[test]
fn preserved_shapes_refine_exactly_after_reference_rewrites_and_appends() {
    let mut graph = Graph {
        types: vec![
            integer(1),
            integer(2),
            ty(Kind::Pointer(TypeId(1))),
            ty(Kind::Pointer(TypeId(2))),
            ty(Kind::Const(TypeId(1))),
        ],
    };
    let (_, mut shapes) = crate::partition_recording_shapes(&graph, Limits::default()).unwrap();
    graph.types.push(Type { name: b"node".to_vec(), root: true, kind: Kind::Forward { kind: 6 } });
    shapes.append_unique();
    graph.types[2].kind = Kind::Pointer(TypeId(6));
    graph.types[3].kind = Kind::Pointer(TypeId(6));
    graph.types.push(ty(Kind::Const(TypeId(6))));
    shapes.append_alias(4).unwrap();
    let check = |graph: &Graph| {
        let cached = crate::partition_from_shapes(graph, Limits::default(), &shapes).unwrap();
        let fresh = partition(graph, Limits::default()).unwrap();
        assert_eq!(cached.class_of, fresh.class_of);
        assert_eq!(cached.classes, fresh.classes);
    };
    check(&graph);
    graph.types[2].kind = Kind::Pointer(TypeId(3));
    check(&graph);
    let too_few = Limits { max_references: 3, ..Limits::default() };
    assert!(crate::partition_from_shapes(&graph, too_few, &shapes).is_err());
    graph.types[2].kind = Kind::Pointer(TypeId(99));
    assert!(crate::partition_from_shapes(&graph, Limits::default(), &shapes).is_err());
    assert!(shapes.append_alias(usize::MAX).is_err());
}

#[test]
fn preserved_shape_counts_are_checked_and_empty_graphs_work() {
    let mut graph = Graph::default();
    let (_, shapes) = crate::partition_recording_shapes(&graph, Limits::default()).unwrap();
    assert!(crate::partition_from_shapes(&graph, Limits::default(), &shapes).unwrap().classes.is_empty());
    graph.types.push(integer(1));
    assert!(crate::partition_from_shapes(&graph, Limits::default(), &shapes).is_err());
}

fn original_refinement(graph: &Graph) -> (Partition, Vec<usize>) {
    let mut seeds = HashMap::new();
    let mut blocks: Vec<Vec<usize>> = Vec::new();
    let mut classes = Vec::new();
    for (node, ty) in graph.types.iter().enumerate() {
        let next = seeds.len();
        let class = *seeds.entry(ty.shape()).or_insert(next);
        if class == blocks.len() {
            blocks.push(Vec::new());
        }
        blocks[class].push(node);
        classes.push(class);
    }
    let incoming = crate::incoming(graph, Limits::default()).unwrap();
    (crate::refine(incoming, classes.clone(), blocks).0, classes)
}

#[test]
fn acyclic_hashcons_matches_original_refinement_with_reversed_ids_repeated_slots_and_void() {
    let mut random = 123u64;
    let mut draw = |max: u32| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random % u64::from(max)) as u32
    };
    for trial in 0..300 {
        let n = draw(80) + 1;
        let mut types = Vec::new();
        for index in 0..n {
            let a = TypeId(draw(index + 1));
            let b = TypeId(draw(index + 1));
            types.push(match draw(6) {
                0 => integer(draw(3)),
                1 => ty(Kind::Pointer(a)),
                2 => ty(Kind::Const(a)),
                3 => ty(Kind::Array { element: a, index: b, count: 3 }),
                4 => ty(Kind::Function { returns: a, args: vec![b, a, TypeId(0)], variadic: false }),
                _ => structure(&[a.0, a.0, b.0]),
            });
        }
        if trial % 2 == 0 {
            types.reverse();
            for ty in &mut types {
                ty.kind.map_refs(|id| if id.0 == 0 { id } else { TypeId(n + 1 - id.0) });
            }
        }
        let graph = Graph { types };
        let (expected, seeds) = original_refinement(&graph);
        let incoming = crate::incoming(&graph, Limits::default()).unwrap();
        let actual = crate::dag::partition(&graph, &incoming, &seeds).unwrap().0;
        assert_eq!(actual.class_of, expected.class_of);
        assert_eq!(actual.classes, expected.classes);
        let public = partition(&graph, Limits::default()).unwrap();
        assert_eq!(public.class_of, expected.class_of);
        assert_eq!(public.classes, expected.classes);
    }
}

#[test]
fn a_disconnected_cycle_discards_the_entire_dag_result_and_uses_exact_refinement() {
    let graph = Graph {
        types: vec![
            integer(1),
            ty(Kind::Pointer(TypeId(1))),
            ty(Kind::Pointer(TypeId(4))),
            ty(Kind::Pointer(TypeId(3))),
            ty(Kind::Function { returns: TypeId(1), args: vec![TypeId(2), TypeId(2), TypeId(0)], variadic: false }),
        ],
    };
    let (expected, seeds) = original_refinement(&graph);
    let incoming = crate::incoming(&graph, Limits::default()).unwrap();
    assert!(crate::dag::partition(&graph, &incoming, &seeds).is_none());
    let actual = partition(&graph, Limits::default()).unwrap();
    assert_eq!(actual.class_of, expected.class_of);
    assert_eq!(actual.classes, expected.classes);
}
