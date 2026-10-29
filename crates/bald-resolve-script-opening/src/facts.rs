//! Script openings commonly observe one name; avoid hashing that singleton.
use super::{Facts, Key};
use rustc_hash::FxHashMap;

#[derive(Default)]
pub(super) enum FactTable {
    #[default]
    Empty,
    One(Key, Facts),
    Many(FxHashMap<Key, Facts>),
}
impl FactTable {
    pub(super) fn ensure(&mut self, key: Key) -> &mut Facts {
        if matches!(self, Self::Empty) {
            *self = Self::One(key, Facts::default());
        }
        if matches!(self, Self::One(old, _) if *old != key) {
            let Self::One(old, fact) = std::mem::take(self) else {
                unreachable!();
            };
            *self = Self::Many(FxHashMap::from_iter([(old, fact)]));
        }
        match self {
            Self::One(_, fact) => fact,
            Self::Many(facts) => facts.entry(key).or_default(),
            Self::Empty => unreachable!(),
        }
    }
    #[inline]
    pub(super) fn get(&self, key: &Key) -> Option<&Facts> {
        match self {
            Self::Empty => None,
            Self::One(old, fact) => (old == key).then_some(fact),
            Self::Many(facts) => facts.get(key),
        }
    }
    #[inline]
    pub(super) fn get_mut(&mut self, key: &Key) -> Option<&mut Facts> {
        match self {
            Self::Empty => None,
            Self::One(old, fact) => (old == key).then_some(fact),
            Self::Many(facts) => facts.get_mut(key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_promotes_without_losing_read_history_or_key_namespace() {
        let mut facts = FactTable::default();
        assert!(facts.get(&Key::Table(7)).is_none());
        facts.ensure(Key::Table(7)).reference = Some(3);
        facts.ensure(Key::Table(7)).definition = Some(9);
        assert!(matches!(facts, FactTable::One(_, _)));
        assert!(facts.get(&Key::Missing(7)).is_none());
        facts.ensure(Key::Missing(7)).weak_reference = Some(4);
        assert!(matches!(facts, FactTable::Many(_)));
        facts.ensure(Key::Table(11)).external_reference = Some(5);
        assert_eq!(facts.get(&Key::Table(7)).unwrap().reference, Some(3));
        assert_eq!(facts.get(&Key::Table(7)).unwrap().definition, Some(9));
        assert_eq!(facts.get(&Key::Missing(7)).unwrap().weak_reference, Some(4));
        assert_eq!(
            facts.get(&Key::Table(11)).unwrap().external_reference,
            Some(5)
        );
        facts.get_mut(&Key::Table(7)).unwrap().reference = Some(1);
        assert_eq!(facts.ensure(Key::Table(7)).reference, Some(1));
        assert!(facts.get_mut(&Key::Missing(11)).is_none());
    }
}
