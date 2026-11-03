//! Opt-in archive occurrence identity for linker reports, independent of paths.
use rustc_hash::FxHashSet;
use std::sync::Mutex;

type SourceKey = (usize, usize);

struct Occurrence {
    name: String,
    position: usize,
    members: Vec<SourceKey>,
}

#[derive(Default)]
pub struct Archives(Mutex<Vec<Occurrence>>);

impl Archives {
    /// Called once per actual archive opening. Members' retained name buffers
    /// identify that opening even when a path or member basename is repeated.
    pub fn record<'a>(&self, name: &str, position: usize, names: impl Iterator<Item = &'a str>) {
        let members = names.map(|name| (name.as_ptr() as usize, name.len())).collect();
        self.0.lock().unwrap_or_else(|error| error.into_inner()).push(Occurrence {
            name: name.to_owned(),
            position,
            members,
        });
    }

    pub fn counts(&self, selected: impl Iterator<Item = SourceKey>) -> Vec<(String, usize, usize)> {
        let selected: FxHashSet<_> = selected.collect();
        let archives = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let mut order: Vec<_> = (0..archives.len()).collect();
        // Top-level expansion is parallel; expansion within an input script is
        // sequential, so insertion order breaks ties within a command position.
        order.sort_by_key(|&index| (archives[index].position, index));
        order
            .into_iter()
            .map(|index| {
                let archive = &archives[index];
                let extracted = archive.members.iter().filter(|member| selected.contains(member)).count();
                (archive.name.clone(), archive.members.len(), extracted)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Archives;

    #[test]
    fn repeated_paths_and_duplicate_member_names_keep_their_occurrences() {
        let reports = Archives::default();
        let first = ["lib.a(same.o)".to_owned(), "lib.a(same.o)".to_owned()];
        let second = ["lib.a(same.o)".to_owned(), "lib.a(same.o)".to_owned()];
        reports.record("lib.a", 2, second.iter().map(String::as_str));
        reports.record("empty.a", 1, std::iter::empty());
        reports.record("lib.a", 0, first.iter().map(String::as_str));
        let keys = [&first[0], &second[1]].map(|name| (name.as_ptr() as usize, name.len()));
        assert_eq!(
            reports.counts(keys.into_iter()),
            [("lib.a".into(), 2, 1), ("empty.a".into(), 0, 0), ("lib.a".into(), 2, 1)]
        );
    }
}
