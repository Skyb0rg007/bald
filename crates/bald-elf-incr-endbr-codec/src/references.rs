//! Merge newly discovered head references without shifting the old list per site.
use crate::Reference;
fn key(row: &Reference) -> (u32, u32) {
    (row.section, row.ordinal)
}
pub fn merge(rows: &mut Vec<Reference>, mut additions: Vec<Reference>) -> Option<()> {
    if additions.is_empty() {
        return Some(());
    }
    additions.sort_unstable_by_key(key);
    if rows.windows(2).any(|r| key(&r[0]) >= key(&r[1]))
        || additions.windows(2).any(|r| key(&r[0]) == key(&r[1]))
    {
        return None;
    }
    let mut result = Vec::with_capacity(rows.len().checked_add(additions.len())?);
    let mut old = rows.iter().peekable();
    for new in additions {
        while old.peek().is_some_and(|row| key(row) < key(&new)) {
            result.push(old.next()?.clone());
        }
        if old.peek().is_some_and(|row| key(row) == key(&new)) {
            return None;
        }
        result.push(new);
    }
    result.extend(old.cloned());
    *rows = result;
    Some(())
}
