//! Rayon job-local root observations, flushed once per nonempty job.
use bald_coff::CoffObject;
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::Def;
use rayon::prelude::*;
use std::sync::Mutex;

type Row<'a> = (&'a [u8], Def);
pub struct Batch<'r, 'a> {
    store: &'r Mutex<Vec<Row<'a>>>,
    pending: Vec<Row<'a>>,
}
impl<'r, 'a> Batch<'r, 'a> {
    pub fn new(store: &'r Mutex<Vec<(&'a [u8], Def)>>) -> Self {
        Self {
            store,
            pending: Vec::new(),
        }
    }
    #[inline]
    pub fn observe(
        &mut self,
        objects: &[CoffObject<'_>],
        direct: bool,
        name: &'a [u8],
        definition: Def,
    ) {
        if crate::observes(objects, direct, name, definition) {
            self.pending.push((name, definition));
        }
    }
}
impl Clone for Batch<'_, '_> {
    fn clone(&self) -> Self {
        // A new iterator job owns new rows, rather than copying its parent's.
        Self::new(self.store)
    }
}
impl Drop for Batch<'_, '_> {
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            self.store
                .lock()
                .unwrap()
                .extend(std::mem::take(&mut self.pending));
        }
    }
}

/// Collect names and their owners together. A single worker writes directly
/// into the final vectors instead of copying Rayon unzip's temporary lists.
pub fn collect<'a, N: Send, O: Send>(
    definitions: &NameMap<'a, Def>,
    observed: &Mutex<Vec<(&'a [u8], Def)>>,
    visit: impl Fn(&mut Batch<'_, 'a>, (&'a [u8], &Def)) -> (N, O) + Send + Sync,
) -> (Vec<N>, Vec<O>) {
    if rayon::current_num_threads() == 1 {
        let mut names = Vec::with_capacity(definitions.len());
        let mut owners = Vec::with_capacity(definitions.len());
        let mut batch = Batch::new(observed);
        for entry in definitions.entries() {
            let (name, owner) = visit(&mut batch, entry);
            names.push(name);
            owners.push(owner);
        }
        (names, owners)
    } else {
        definitions
            .par_iter()
            .map_with(Batch::new(observed), visit)
            .unzip()
    }
}

#[cfg(test)]
mod tests {
    use super::Batch;
    use bald_pe_write_plan::Def;
    use std::sync::Mutex;

    #[test]
    fn serial_and_parallel_collection_preserve_pairs_and_sparse_root_obligations() {
        for count in [0usize, 17, 4097] {
            let names: Vec<_> = (0..count)
                .map(|index| {
                    format!(
                        "{}_{index}",
                        if index % 37 == 0 { "__imp" } else { "ordinary" }
                    )
                })
                .collect();
            let groups = vec![
                names
                    .iter()
                    .enumerate()
                    .map(|(index, name)| {
                        (
                            name.as_bytes(),
                            Def::synthetic(index as u64 + 1, Default::default()),
                        )
                    })
                    .collect(),
            ];
            let definitions = bald_pe_names::names::NameMap::from_groups(&groups, |_, _| {
                panic!("duplicate test name")
            });
            let mut prior = None;
            for threads in [1, 4] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let observed = Mutex::new(Vec::new());
                let (names, owners) = pool.install(|| {
                    super::collect(&definitions, &observed, |batch, (name, def)| {
                        batch.observe(&[], true, name, *def);
                        ((name.to_vec(), def.rva), def.rva % 7)
                    })
                });
                let mut pairs: Vec<_> = names.into_iter().zip(owners).collect();
                pairs.sort_unstable();
                assert_eq!(pairs.len(), count);
                let mut roots: Vec<_> = observed
                    .into_inner()
                    .unwrap()
                    .into_iter()
                    .map(|(name, def)| (name.to_vec(), def.rva))
                    .collect();
                roots.sort_unstable();
                assert_eq!(
                    roots,
                    pairs
                        .iter()
                        .filter(|((name, _), _)| name.starts_with(b"__imp_"))
                        .map(|(name, _)| name.clone())
                        .collect::<Vec<_>>()
                );
                if let Some(previous) = &prior {
                    assert_eq!(&pairs, previous);
                }
                prior = Some(pairs);
            }
        }
    }

    #[test]
    fn cloned_and_parallel_jobs_publish_each_observation_once() {
        for count in [1usize, 31, 257, 4097] {
            let names: Vec<_> = (0..count).map(|index| format!("__imp_{index}")).collect();
            let rows = Mutex::new(Vec::new());
            let definition = Def::synthetic(123, Default::default());
            let mut initial = Batch::new(&rows);
            initial.observe(&[], true, names[0].as_bytes(), definition);
            drop(initial.clone());
            std::thread::scope(|scope| {
                for chunk in names[1..].chunks(count.div_ceil(4).max(1)) {
                    let mut batch = initial.clone();
                    scope.spawn(move || {
                        for name in chunk {
                            batch.observe(&[], true, name.as_bytes(), definition);
                        }
                        batch.observe(&[], true, b"ordinary", definition);
                    });
                }
            });
            drop(initial);
            let mut actual = rows.into_inner().unwrap();
            actual.sort_unstable_by(|left, right| left.0.cmp(right.0));
            let mut expected: Vec<_> = names.iter().map(|name| name.as_bytes()).collect();
            expected.sort_unstable();
            assert_eq!(actual.iter().map(|row| row.0).collect::<Vec<_>>(), expected);
            assert!(actual.iter().all(|row| row.1.rva == 123));
        }
    }
}
