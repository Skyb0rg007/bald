//! Resource directory identities and encounter order.
use std::collections::BTreeMap;

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Name {
    String(Vec<u16>),
    Id(u32),
}

#[derive(Default)]
pub struct EncounterOrder {
    types: BTreeMap<Name, usize>,
    names: BTreeMap<Name, BTreeMap<Name, usize>>,
    next: usize,
}
impl EncounterOrder {
    pub fn note(&mut self, typ: &Name, name: &Name) {
        if matches!(typ, Name::String(_)) && !self.types.contains_key(typ) {
            self.types.insert(typ.clone(), self.next);
            self.next += 1;
        }
        if matches!(name, Name::String(_)) {
            let names = self.names.entry(typ.clone()).or_default();
            if !names.contains_key(name) {
                names.insert(name.clone(), self.next);
                self.next += 1;
            }
        }
    }
    pub fn type_at(&self, typ: &Name) -> usize {
        self.types.get(typ).copied().unwrap_or(0)
    }
    pub fn name_at(&self, typ: &Name, name: &Name) -> usize {
        self.names.get(typ).and_then(|names| names.get(name)).copied().unwrap_or(0)
    }
}

fn lower(unit: u16) -> u16 {
    if unit < 128 {
        return u16::from((unit as u8).to_ascii_lowercase());
    }
    char::from_u32(u32::from(unit))
        .and_then(|ch| ch.to_lowercase().next())
        .filter(|&ch| u32::from(ch) <= u32::from(u16::MAX))
        .map_or(unit, |ch| ch as u16)
}

pub fn ordered<T>(names: &BTreeMap<Name, T>, gnu: bool) -> Vec<(&Name, &T)> {
    let mut names: Vec<_> = names.iter().collect();
    if gnu {
        names.sort_by(|(left, _), (right, _)| match (left, right) {
            (Name::String(left), Name::String(right)) => {
                left.iter().map(|&c| lower(c)).cmp(right.iter().map(|&c| lower(c)))
            }
            _ => left.cmp(right),
        });
    }
    names
}
