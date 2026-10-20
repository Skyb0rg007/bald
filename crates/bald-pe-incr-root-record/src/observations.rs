//! Rayon job-local root observations, flushed once per nonempty job.
use bald_coff::CoffObject;
use bald_pe_write_plan::Def;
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

#[cfg(test)]
mod tests {
    use super::Batch;
    use bald_pe_write_plan::Def;
    use std::sync::Mutex;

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
