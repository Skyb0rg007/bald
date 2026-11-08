//! Original read placeholders and post-plugin archive insertion order.
use bald_input_origin::{Origin, Source};
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use rustc_hash::FxHashMap;

type Key = ((usize, usize), u32);
struct Read<'link> {
    source: Source<'link>,
    live: bool,
    order: usize,
}
/// Cold state created only for a GNU plugin compilation.
pub struct ReadOrder<'link> {
    reads: Vec<Option<Read<'link>>>,
}
impl<'link> ReadOrder<'link> {
    pub fn with_capacity(count: usize) -> Self {
        Self { reads: (0..count).map(|_| None).collect() }
    }
    /// A fat IR member declined before claiming still delimits its archive.
    /// Insert gaps in reverse order so the compacted coordinates remain valid.
    pub fn insert_unclaimed(&mut self, unit: &bald_input_types::LtoUnit<'link>, index: usize) {
        let source =
            Origin::default().with_archive_name_len(unit.archive_name_len).with_rank(unit.rank).source(unit.name);
        self.reads.insert(index, Some(Read { source, live: false, order: 0 }));
    }
    pub fn record(
        &mut self,
        storage: &'link LinkStorage,
        unit: &RawInput<'link>,
        index: usize,
        live: bool,
        load_rank: usize,
    ) {
        let (name, origin) = match unit {
            RawInput::Object(object) => (object.name, object.origin),
            RawInput::Lto(unit) => {
                (unit.name, Origin::default().with_archive_name_len(unit.archive_name_len).with_rank(unit.rank))
            }
            RawInput::Member(unit) => {
                (unit.name, Origin::default().with_archive_name_len(unit.archive_name_len).with_rank(unit.rank))
            }
            RawInput::Dso(dso) => (storage.retain(dso.name.clone()).as_str(), Origin::default().with_rank(dso.rank)),
        };
        self.reads[index] = Some(Read { source: origin.source(name), live, order: load_rank });
    }
    /// Return positive timeline positions for original native inputs. Compiler
    /// outputs have no original identity and keep zero, outside this timeline.
    pub fn placements(&self, sources: &[Source<'_>], fresh_orders: &[u32]) -> Vec<usize> {
        let count = self.reads.len();
        let sentinel = count;
        // Index only surviving native sources. Most original archive members
        // never enter the output, but still delimit physical archive runs.
        let mut current = FxHashMap::with_capacity_and_hasher(sources.len(), Default::default());
        let mut duplicates = vec![None; sources.len()];
        let mut mapping = vec![None; sources.len()];
        for (slot, source) in sources.iter().enumerate() {
            duplicates[slot] = current.insert(key(*source), slot);
        }
        let mut archive_count = 0;
        let mut previous_archive = None;
        let mut archive = vec![None; count];
        let mut preceding = vec![sentinel; count];
        let mut regular = sentinel;
        for (index, read) in self.reads.iter().enumerate() {
            let Some(read) = read else { continue };
            let mut slot = current.get(&key(read.source)).copied();
            while let Some(at) = slot {
                mapping[at] = Some(index);
                slot = duplicates[at];
            }
            if let (name, Some(_)) = read.source.encoded_parts() {
                let identity = (name, read.source.origin.rank());
                if previous_archive != Some(identity) {
                    archive_count += 1;
                    previous_archive = Some(identity);
                }
                archive[index] = Some(archive_count - 1);
            } else {
                previous_archive = None;
                if read.live {
                    regular = index;
                }
            }
            preceding[index] = regular;
        }
        // Selected IR and DSO placeholders survive even when no native
        // object remains. Compaction can leave sparse original read ranks.
        let mut ordered: Vec<_> = self
            .reads
            .iter()
            .enumerate()
            .filter_map(|(index, read)| read.as_ref().filter(|read| read.live).map(|read| (read.order, index)))
            .collect();
        if !ordered.windows(2).all(|pair| pair[0].0 <= pair[1].0) {
            ordered.sort_unstable_by_key(|&(order, _)| order);
        }
        let mut next = vec![sentinel; count + 1];
        let mut tails = vec![None; archive_count];
        let mut run_tails: Vec<_> = (0..=count).collect();
        let mut owners = vec![sentinel; count];
        let mut tail = sentinel;
        let mut owner = sentinel;
        for (_, index) in ordered {
            next[tail] = index;
            tail = index;
            if let Some(id) = archive[index] {
                tails[id] = Some(index);
            } else {
                owner = index;
            }
            owners[index] = owner;
            run_tails[owner] = index;
        }
        let mut fresh: Vec<_> = mapping
            .iter()
            .enumerate()
            .filter_map(|(slot, index)| {
                let index = (*index)?;
                let read = self.reads[index].as_ref()?;
                (!read.live && fresh_orders[slot] != 0 && archive[index].is_some())
                    .then_some((fresh_orders[slot], index))
            })
            .collect();
        // GNU rescans an archive's map in member order, independently of
        // the order in which generated/native undefined names were queued.
        fresh.sort_unstable_by_key(|&(_, index)| index);
        for (_, index) in fresh {
            let id = archive[index].expect("fresh archive member");
            let anchor = tails[id].unwrap_or(run_tails[preceding[index]]);
            next[index] = next[anchor];
            next[anchor] = index;
            let owner = if anchor == sentinel { sentinel } else { owners[anchor] };
            owners[index] = owner;
            if run_tails[owner] == anchor {
                run_tails[owner] = index;
            }
            tails[id] = Some(index);
        }
        let mut positions = vec![0; count];
        let mut index = next[sentinel];
        let mut position = 1;
        while index != sentinel {
            positions[index] = position;
            position += 1;
            index = next[index];
        }
        mapping.into_iter().map(|index| index.map_or(0, |index| positions[index])).collect()
    }
}
fn key(source: Source<'_>) -> Key {
    (source.buffer_key(), source.origin.rank())
}

#[cfg(test)]
mod tests {
    use super::{Read, ReadOrder};
    use bald_input_origin::{Origin, Source};
    fn source(name: &str, archive: u32, rank: u32) -> Source<'_> {
        Origin::default().with_archive_name_len(archive).with_rank(rank).source(name)
    }
    fn history<'a>(sources: &[Source<'a>], live: &[bool], order: &[usize]) -> ReadOrder<'a> {
        ReadOrder {
            reads: sources
                .iter()
                .enumerate()
                .map(|(i, source)| Some(Read { source: *source, live: live[i], order: order[i] }))
                .collect(),
        }
    }
    #[test]
    fn sparse_outputs_keep_boundaries_and_repeated_current_sources() {
        let unused: Vec<_> = (0..32).map(|i| format!("B(unused{i}.o)")).collect();
        let a = source("A(a.o)", 1, 2);
        let main = source("main.bc", 0, 1);
        let tail = source("tail.o", 0, 3);
        let mut original = vec![main, a];
        original.extend(unused.iter().map(|name| source(name, 1, 2)));
        original.push(tail);
        let mut live = vec![false; original.len()];
        live[0] = true;
        live[1] = true;
        live[original.len() - 1] = true;
        let mut order: Vec<_> = (0..original.len()).collect();
        order[original.len() - 1] = 2;
        let h = history(&original, &live, &order);
        assert_eq!(h.placements(&[a, a, tail, source("generated.o", 0, 0)], &[0; 4]), [2, 2, 3, 0]);
    }
    #[test]
    fn untouched_archive_joins_preceding_regular_child_run() {
        let s = [source("main.bc", 0, 1), source("A(a.o)", 1, 2), source("B(b.o)", 1, 3), source("tail.o", 0, 4)];
        let h = history(&s, &[true, false, true, true], &[0, 1, 1, 2]);
        assert_eq!(h.placements(&s, &[0, 1, 0, 0]), [1, 3, 2, 4]);
    }
    #[test]
    fn ir_archive_placeholder_anchors_later_native_members() {
        let s = [
            source("main.bc", 0, 1),
            source("A(ir.bc)", 1, 2),
            source("A(a.o)", 1, 2),
            source("A(a2.o)", 1, 2),
            source("B(b.o)", 1, 3),
            source("tail.so", 0, 4),
        ];
        let h = history(&s, &[true, true, false, false, true, true], &[0, 1, 2, 3, 2, 3]);
        assert_eq!(h.placements(&s, &[0, 0, 2, 1, 0, 0]), [1, 2, 3, 4, 5, 6]);
    }
    #[test]
    fn read_ranks_and_exact_buffers_survive_groups_and_repeated_names() {
        let names = ["path(with)paren.a(m.o)".to_owned(), "path(with)paren.a(m.o)".to_owned()];
        let s = [
            source("main.bc", 0, 1),
            source(&names[0], 17, 2),
            source("middle.so", 0, 3),
            source(&names[1], 17, 2),
            source("tail.bc", 0, 5),
        ];
        let h = history(&s, &[true, true, true, false, true], &[0, 20, 10, 30, 40]);
        let mut current = s.to_vec();
        current.push(source("generated.o", 0, 0));
        assert_eq!(h.placements(&current, &[0, 0, 0, 1, 0, 0]), [1, 3, 2, 4, 5, 0]);
    }
}
