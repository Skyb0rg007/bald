//! Differences between two canonical models.
use crate::model::{Bag, Model};
use std::collections::BTreeMap;

/// One category's differences: keys and their counts in each output.
pub struct Difference {
    pub category: String,
    pub only_left: Vec<(String, usize)>,
    pub only_right: Vec<(String, usize)>,
}

fn bags(category: &str, left: &Bag, right: &Bag, out: &mut Vec<Difference>) {
    let mut difference = Difference { category: category.to_owned(), only_left: Vec::new(), only_right: Vec::new() };
    for (key, &count) in left {
        let other = right.get(key).copied().unwrap_or(0);
        if count > other {
            difference.only_left.push((key.clone(), count - other));
        }
    }
    for (key, &count) in right {
        let other = left.get(key).copied().unwrap_or(0);
        if count > other {
            difference.only_right.push((key.clone(), count - other));
        }
    }
    if !difference.only_left.is_empty() || !difference.only_right.is_empty() {
        out.push(difference);
    }
}

fn as_bag<V: ToString>(map: &BTreeMap<String, V>) -> Bag {
    map.iter().map(|(k, v)| (format!("{k}: {}", v.to_string()), 1)).collect()
}

/// Every category in which `left` and `right` differ.
pub fn compare(left: &Model, right: &Model) -> Vec<Difference> {
    let mut out = Vec::new();
    bags("sections", &as_bag(&left.sections), &as_bag(&right.sections), &mut out);
    bags("segments", &left.segments, &right.segments, &mut out);
    bags("dynamic", &left.dynamic, &right.dynamic, &mut out);
    for label in left.ordered.keys().chain(right.ordered.keys()) {
        let (l, r) = (left.ordered.get(label), right.ordered.get(label));
        if l != r && !out.iter().any(|d| d.category == *label) {
            let position = |v: Option<&Vec<String>>| -> Vec<(String, usize)> {
                v.map_or_else(Vec::new, |v| v.iter().enumerate().map(|(i, e)| (format!("#{i} {e}"), 1)).collect())
            };
            let (l, r): (Bag, Bag) = (position(l).into_iter().collect(), position(r).into_iter().collect());
            bags(label, &l, &r, &mut out);
        }
    }
    bags("dynsym", &left.dynsym, &right.dynsym, &mut out);
    bags("symtab", &left.symtab, &right.symtab, &mut out);
    bags("dynamic relocations", &left.dyn_relocs, &right.dyn_relocs, &mut out);
    bags("symbol contents", &left.contents, &right.contents, &mut out);
    out
}
