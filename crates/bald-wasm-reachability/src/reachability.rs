//! Parallel native reachability. Exceptional edges leave the ordered walk intact.
use crate::reachable::Reachable;

use crate::definitions::Definitions;
use crate::object::Object;
use crate::values::FrozenResolution;
use bald_wasm_binary::Ref;
use hashbrown::HashMap;
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

struct Marks {
    rows: Vec<(usize, usize)>,
    bits: Vec<AtomicU64>,
}
impl Marks {
    fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        let mut rows = Vec::new();
        let mut bits = Vec::new();
        for len in lengths {
            rows.push((bits.len(), len));
            bits.extend((0..len.div_ceil(64)).map(|_| AtomicU64::new(0)));
        }
        Self { rows, bits }
    }
    #[inline]
    fn mark(&self, (object, item): Ref) -> bool {
        let (base, len) = self.rows[object];
        assert!(item < len);
        let word = &self.bits[base + item / 64];
        let bit = 1u64 << (item % 64);
        word.load(Ordering::Relaxed) & bit == 0 && word.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }
    fn each(&self, mut visit: impl FnMut(Ref)) {
        for (object, &(base, len)) in self.rows.iter().enumerate() {
            for (offset, word) in self.bits[base..base + len.div_ceil(64)].iter().enumerate() {
                let mut word = word.load(Ordering::Relaxed);
                while word != 0 {
                    visit((object, offset * 64 + word.trailing_zeros() as usize));
                    word &= word - 1;
                }
            }
        }
    }
    fn freeze(self) -> Reachable {
        Reachable::from_bits(
            self.rows,
            self.bits.into_iter().map(AtomicU64::into_inner).collect(),
        )
    }
}
struct Graph<'a, 'input> {
    objects: &'a [Object<'input>],
    active: &'a [bool],
    defs: &'a Definitions<'input>,
    cache: &'a FrozenResolution,
    synthetic: usize,
    bounds: &'a HashMap<String, &'input str>,
    symbols: Marks,
    code: Marks,
    data: Marks,
    globals: Marks,
    tags: Marks,
    failed: AtomicBool,
    jobs: AtomicUsize,
    job_limit: usize,
}
impl Graph<'_, '_> {
    #[inline]
    fn enqueue(&self, r: Ref, found: &mut Vec<Ref>) {
        let r = self
            .cache
            .resolve(r, || crate::link::resolve(self.objects, self.defs, r));
        if self.symbols.mark(r) {
            let object = &self.objects[r.0];
            let symbol = &object.symbols[r.1];
            // Literal data has no outgoing edges. Mark it on the discovering
            // worker instead of creating a frontier item (and potentially a
            // separate task) solely to mark the segment in the next round.
            if symbol.kind == 1
                && r.0 != self.synthetic
                && !symbol.undefined()
                && !symbol.common()
                && !symbol.absolute()
                && !object.discarded(symbol)
                && object.data[symbol.index as usize].relocs.is_empty()
            {
                self.data.mark((r.0, symbol.index as usize));
            } else {
                found.push(r);
            }
        }
    }
    fn expand(&self, r: Ref, found: &mut Vec<Ref>) -> Option<()> {
        let o = &self.objects[r.0];
        let s = &o.symbols[r.1];
        if s.undefined() {
            return Some(());
        }
        if o.discarded(s) {
            return None;
        }
        if r.0 == self.synthetic
            && let Some(section) = self.bounds.get(s.name)
        {
            for (oi, object) in self
                .objects
                .iter()
                .enumerate()
                .filter(|(i, _)| self.active[*i])
            {
                for (di, name) in object.data_names.iter().enumerate() {
                    let chunk = &object.data[di];
                    if name == section && !chunk.discarded && self.data.mark((oi, di)) {
                        for rel in object
                            .relocs(chunk)
                            .iter()
                            .filter(|r| !matches!(r.kind, 6 | 9))
                        {
                            self.enqueue((oi, rel.index()), found);
                        }
                    }
                }
            }
        }
        if s.common() || s.absolute() {
            return Some(());
        }
        let chunk = match s.kind {
            0 => {
                let index = s.index as usize - o.imports.len();
                if !self.code.mark((r.0, index)) {
                    return Some(());
                }
                &o.code[index]
            }
            1 => {
                let index = s.index as usize;
                if !self.data.mark((r.0, index)) {
                    return Some(());
                }
                &o.data[index]
            }
            2 => {
                let index = s.index as usize - o.globals.len();
                if !self.globals.mark((r.0, index)) {
                    return Some(());
                }
                for reference in &o.global_refs[index] {
                    if reference.kind != 6 {
                        self.enqueue((r.0, o.global_symbol(index, reference).ok()?), found);
                    }
                }
                &o.defined_globals[index]
            }
            4 => {
                self.tags
                    .mark((r.0, s.index as usize - o.tag_imports.len()));
                return Some(());
            }
            5 => return Some(()),
            _ => return None,
        };
        for rel in o.relocs(chunk).iter().filter(|r| !matches!(r.kind, 6 | 9)) {
            self.enqueue((r.0, rel.index()), found);
        }
        Some(())
    }
}
// A bounded number of live tasks can split small frontiers across workers,
// while long narrow chains stay in their current task without per-edge spawns.
struct Job<'a>(&'a AtomicUsize);
impl Drop for Job<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
fn chase<'sc, 'input: 'sc>(
    scope: &rayon::Scope<'sc>,
    graph: &'sc Graph<'sc, 'input>,
    mut batch: Vec<Ref>,
) {
    let _job = Job(&graph.jobs);
    let mut found = Vec::new();
    loop {
        if graph.failed.load(Ordering::Relaxed) {
            return;
        }
        for r in batch.drain(..) {
            if graph.expand(r, &mut found).is_none() {
                graph.failed.store(true, Ordering::Relaxed);
                return;
            }
        }
        if found.is_empty() {
            return;
        }
        while found.len() > 1 {
            let jobs = graph.jobs.load(Ordering::Relaxed);
            if jobs >= graph.job_limit {
                break;
            }
            if graph
                .jobs
                .compare_exchange(jobs, jobs + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let tail = found.split_off(found.len() / 2);
            scope.spawn(move |scope| chase(scope, graph, tail));
        }
        std::mem::swap(&mut found, &mut batch);
    }
}

#[expect(clippy::too_many_arguments)]
pub fn mark(
    objects: &[Object<'_>],
    active: &[bool],
    defs: &Definitions<'_>,
    cache: &FrozenResolution,
    synthetic: usize,
    bounds: &HashMap<String, &str>,
    seeds: &[Ref],
    pool: &rayon::ThreadPool,
    symbols: &mut Reachable,
    code: &mut Reachable,
    data: &mut Reachable,
    globals: &mut BTreeSet<Ref>,
    tags: &mut BTreeSet<Ref>,
) -> bool {
    let graph = Graph {
        objects,
        active,
        defs,
        cache,
        synthetic,
        bounds,
        symbols: Marks::new(objects.iter().map(|o| o.symbols.len())),
        code: Marks::new(objects.iter().map(|o| o.code.len())),
        data: Marks::new(objects.iter().map(|o| o.data.len())),
        globals: Marks::new(objects.iter().map(|o| o.defined_globals.len())),
        tags: Marks::new(objects.iter().map(|o| o.tags.len())),
        failed: AtomicBool::new(false),
        jobs: AtomicUsize::new(0),
        job_limit: pool.current_num_threads().saturating_mul(2),
    };
    for r in symbols.iter() {
        graph.symbols.mark(r);
    }
    for r in code.iter() {
        graph.code.mark(r);
    }
    for r in data.iter() {
        graph.data.mark(r);
    }
    for &r in globals.iter() {
        graph.globals.mark(r);
    }
    for &r in tags.iter() {
        graph.tags.mark(r);
    }
    let mut pending = Vec::new();
    for &seed in seeds {
        graph.enqueue(seed, &mut pending);
    }
    let batch_size = pending.len().div_ceil(graph.job_limit).max(1);
    graph
        .jobs
        .store(pending.len().div_ceil(batch_size), Ordering::Relaxed);
    pool.scope(|scope| {
        for seeds in pending.chunks(batch_size) {
            let batch = seeds.to_vec();
            let graph = &graph;
            scope.spawn(move |scope| chase(scope, graph, batch));
        }
    });
    debug_assert_eq!(graph.jobs.load(Ordering::Relaxed), 0);
    if graph.failed.load(Ordering::Relaxed) {
        return false;
    }
    *symbols = graph.symbols.freeze();
    *code = graph.code.freeze();
    *data = graph.data.freeze();
    graph.globals.each(|r| {
        globals.insert(r);
    });
    graph.tags.each(|r| {
        tags.insert(r);
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{object::Comdat, values::ResolutionCache};
    use bald_wasm_binary::binary::{blob, name, section, uint};

    fn fixture(edges: &[Vec<usize>]) -> Vec<u8> {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut data = Vec::new();
        uint(&mut data, edges.len() as u32);
        let mut starts = Vec::new();
        for edges in edges {
            data.extend([0, 0x41, 0, 0x0b]);
            uint(&mut data, edges.len() as u32 * 4);
            starts.push(data.len());
            data.resize(data.len() + edges.len() * 4, 0);
        }
        section(&mut bytes, 11, &data);
        let mut symbols = Vec::new();
        uint(&mut symbols, edges.len() as u32);
        for (index, edges) in edges.iter().enumerate() {
            symbols.extend([1, 2]); // Local data definitions.
            name(&mut symbols, &format!("node-{index}"));
            uint(&mut symbols, index as u32);
            uint(&mut symbols, 0);
            uint(&mut symbols, edges.len() as u32 * 4);
        }
        let mut linking = Vec::new();
        name(&mut linking, "linking");
        linking.extend([2, 8]);
        blob(&mut linking, &symbols);
        section(&mut bytes, 0, &linking);
        let mut relocs = Vec::new();
        name(&mut relocs, "reloc.DATA");
        uint(&mut relocs, 0);
        uint(
            &mut relocs,
            edges.iter().map(Vec::len).sum::<usize>() as u32,
        );
        for (index, edges) in edges.iter().enumerate() {
            for (offset, &target) in edges.iter().enumerate() {
                relocs.push(5); // R_WASM_MEMORY_ADDR_I32
                uint(&mut relocs, (starts[index] + offset * 4) as u32);
                uint(&mut relocs, target as u32);
                uint(&mut relocs, 0);
            }
        }
        section(&mut bytes, 0, &relocs);
        bytes
    }

    #[test]
    fn literal_leaves_keep_reachability_bounds_and_discarded_fallback() {
        let edges = vec![vec![1, 2], vec![3], vec![], vec![], vec![]];
        let bytes = fixture(&edges);
        let mut objects = vec![crate::parse::parse("leaves.o".into(), &bytes).unwrap()];
        objects[0].data_names.fill("bucket");
        let cache = ResolutionCache::new([5]);
        for i in 0..5 {
            cache.set((0, i), (0, i));
        }
        let frozen = cache.freeze();
        let defs = Definitions::new();
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            for synthetic in [usize::MAX, 0] {
                let bounds = HashMap::from([("node-2".to_owned(), "bucket")]);
                let mut symbols = Reachable::new([5], true);
                let mut code = Reachable::new([0], true);
                let mut data = Reachable::new([5], true);
                assert!(mark(
                    &objects,
                    &[true],
                    &defs,
                    &frozen,
                    synthetic,
                    &bounds,
                    &[(0, 0), (0, 2), (0, 0)],
                    &pool,
                    &mut symbols,
                    &mut code,
                    &mut data,
                    &mut BTreeSet::new(),
                    &mut BTreeSet::new()
                ));
                assert_eq!(
                    symbols.into_sorted_positions(),
                    (0..4).map(|i| (0, i)).collect::<Vec<_>>()
                );
                let last = if synthetic == 0 { 5 } else { 4 };
                assert_eq!(
                    data.into_sorted_positions(),
                    (0..last).map(|i| (0, i)).collect::<Vec<_>>()
                );
            }
            objects[0].comdats.push(Comdat {
                name: "discarded",
                entries: vec![],
            });
            objects[0].data[2].discarded = true;
            let mut symbols = Reachable::new([5], true);
            let mut code = Reachable::new([0], true);
            let mut data = Reachable::new([5], true);
            data.insert((0, 4));
            assert!(!mark(
                &objects,
                &[true],
                &defs,
                &frozen,
                usize::MAX,
                &HashMap::new(),
                &[(0, 0)],
                &pool,
                &mut symbols,
                &mut code,
                &mut data,
                &mut BTreeSet::new(),
                &mut BTreeSet::new()
            ));
            assert!(symbols.into_sorted_positions().is_empty());
            assert_eq!(data.into_sorted_positions(), [(0, 4)]);
            objects[0].data[2].discarded = false;
            objects[0].comdats.clear();
        }
    }

    #[test]
    fn work_stealing_keeps_cycles_dead_subgraphs_and_error_fallback() {
        let edges: Vec<Vec<usize>> = (0..4096)
            .map(|i| {
                let base = i / 2048 * 2048;
                vec![
                    base + (i + 1) % 2048,
                    base + (i * 17 + 13) % 2048,
                    base + (i * 3 + 7) % 2048,
                ]
            })
            .collect();
        let bytes = fixture(&edges);
        let mut objects = vec![crate::parse::parse("graph.o".into(), &bytes).unwrap()];
        let cache = ResolutionCache::new([edges.len()]);
        for i in 0..edges.len() {
            cache.set((0, i), (0, i));
        }
        let frozen = cache.freeze();
        let defs = Definitions::new();
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            for seeds in [vec![], vec![(0, 0)], vec![(0, 0), (0, 2048), (0, 0)]] {
                let mut expected = BTreeSet::new();
                let mut pending = seeds.clone();
                while let Some(r) = pending.pop() {
                    if expected.insert(r) {
                        pending.extend(edges[r.1].iter().map(|&i| (0, i)));
                    }
                }
                let mut symbols = Reachable::new([edges.len()], true);
                let mut code = Reachable::new([0], true);
                let mut data = Reachable::new([edges.len()], true);
                let mut globals = BTreeSet::new();
                let mut tags = BTreeSet::new();
                assert!(mark(
                    &objects,
                    &[true],
                    &defs,
                    &frozen,
                    usize::MAX,
                    &HashMap::new(),
                    &seeds,
                    &pool,
                    &mut symbols,
                    &mut code,
                    &mut data,
                    &mut globals,
                    &mut tags
                ));
                assert_eq!(symbols.iter().collect::<BTreeSet<_>>(), expected);
                assert_eq!(data.iter().collect::<BTreeSet<_>>(), expected);
                assert_eq!(code.iter().count(), 0);
                assert!(globals.is_empty() && tags.is_empty());
            }
            objects[0].comdats.push(Comdat {
                name: "discarded",
                entries: vec![],
            });
            objects[0].data[35].discarded = true;
            let mut symbols = Reachable::new([edges.len()], true);
            let mut code = Reachable::new([0], true);
            let mut data = Reachable::new([edges.len()], true);
            data.insert((0, 4095));
            assert!(!mark(
                &objects,
                &[true],
                &defs,
                &frozen,
                usize::MAX,
                &HashMap::new(),
                &[(0, 0), (0, 35)],
                &pool,
                &mut symbols,
                &mut code,
                &mut data,
                &mut BTreeSet::new(),
                &mut BTreeSet::new()
            ));
            assert_eq!(symbols.iter().count(), 0);
            assert_eq!(data.iter().collect::<Vec<_>>(), [(0, 4095)]);
            objects[0].data[35].discarded = false;
            objects[0].comdats.clear();
        }
        // Temporary freezing preserves both unvisited and cached coordinates.
        let cache = frozen.thaw();
        assert_eq!(cache.resolve((0, 100), || panic!("lost prefill")), (0, 100));
    }
}
