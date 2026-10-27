//! Owned region aliases with a lookup index built only when it is needed.
use bald_script_name::Name;
use std::sync::OnceLock;

#[derive(Clone, Debug, Default)]
pub struct Aliases {
    entries: Vec<(Name, Name)>,
    index: OnceLock<Box<[usize]>>,
}

impl Aliases {
    pub fn new(entries: Vec<(Name, Name)>) -> Self {
        Self {
            entries,
            index: OnceLock::new(),
        }
    }

    pub fn as_slice(&self) -> &[(Name, Name)] {
        &self.entries
    }

    #[inline]
    pub fn region_of<'a>(&'a self, name: &'a [u8]) -> &'a [u8] {
        match self.entries.as_slice() {
            [] => name,
            [(alias, target)] if alias.as_bytes() == name => target.as_bytes(),
            [_] => name,
            _ => self.indexed_region_of(name),
        }
    }

    fn indexed_region_of<'a>(&'a self, name: &'a [u8]) -> &'a [u8] {
        let index = self.index.get_or_init(|| {
            let mut index: Vec<_> = (0..self.entries.len()).collect();
            // Stable order keeps the first declaration when names repeat.
            index.sort_by(|&left, &right| self.entries[left].0.cmp(&self.entries[right].0));
            index.into_boxed_slice()
        });
        let mut name = name;
        for _ in 0..8 {
            let at = index.partition_point(|&at| self.entries[at].0.as_bytes() < name);
            match index
                .get(at)
                .map(|&at| &self.entries[at])
                .filter(|(alias, _)| alias.as_bytes() == name)
            {
                Some((_, target)) => name = target.as_bytes(),
                None => break,
            }
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::Aliases;
    use bald_script_name::Name;

    #[test]
    fn construction_moves_names_and_lookup_keeps_encounter_order() {
        let entries: Vec<(Name, Name)> =
            vec![("z".into(), "ram".into()), ("a".into(), "rom".into())];
        let pointer = entries[0].0.as_bytes().as_ptr();
        let aliases = Aliases::new(entries);
        assert_eq!(aliases.as_slice()[0].0.as_bytes().as_ptr(), pointer);
        assert!(aliases.index.get().is_none());
        assert_eq!(aliases.region_of(b"a"), b"rom");
        assert_eq!(aliases.as_slice()[0].0, "z");
        assert!(aliases.index.get().is_some());
    }

    #[test]
    fn empty_and_singleton_lookup_do_not_build_an_index() {
        let empty = Aliases::default();
        assert_eq!(empty.region_of(b"ram"), b"ram");
        assert!(empty.index.get().is_none());
        for (alias, target) in [("a", "ram"), ("a", "a")] {
            let aliases = Aliases::new(vec![(alias.into(), target.into())]);
            assert_eq!(aliases.region_of(b"a"), target.as_bytes());
            assert_eq!(aliases.region_of(b"other"), b"other");
            assert!(aliases.index.get().is_none());
        }
    }

    #[test]
    fn indexed_lookup_matches_encounter_order_for_chains_cycles_and_duplicates() {
        for count in 0..=16 {
            let mut entries = (0..count)
                .rev()
                .map(|index| {
                    (
                        format!("a{index}").into(),
                        format!("a{}", (index * 7 + 3) % (count + 3)).into(),
                    )
                })
                .collect::<Vec<_>>();
            entries.extend([
                ("a0".into(), "later".into()),
                (b"a\xff".as_slice().into(), "a0".into()),
            ]);
            let aliases = Aliases::new(entries);
            for query in (0..count + 3)
                .map(|index| format!("a{index}").into_bytes())
                .chain([b"a\xff".to_vec(), b"a\xef\xbf\xbd".to_vec()])
            {
                let mut expected = query.as_slice();
                for _ in 0..8 {
                    let Some((_, target)) = aliases
                        .as_slice()
                        .iter()
                        .find(|(alias, _)| alias.as_bytes() == expected)
                    else {
                        break;
                    };
                    expected = target.as_bytes();
                }
                assert_eq!(aliases.region_of(&query), expected);
            }
        }
    }
}
