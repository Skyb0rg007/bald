//! What each of many objects keeps, where what one keeps asks another to
//! keep more.
//!
//! An edit to widely used code changes hundreds of objects at once, and a
//! section one of them keeps for another reaches further in turn. Working
//! every object out again for each such step took most of a patch's time:
//! here only the objects asked for more are worked out again, together, and
//! each section is read for what it asks once.
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

/// Asks object `.0` to keep its section `.1`.
pub type Ask<'a> = &'a mut dyn FnMut(usize, usize);

/// What object `.0` keeps from the roots `.1`.
pub type Keep<'a, T> = dyn Fn(usize, &[usize]) -> Result<T, String> + Sync + 'a;

pub struct Kept<'a, T> {
    pub keep: &'a Keep<'a, T>,
    /// How many sections object `k` has, and whether it keeps one.
    pub sections: &'a dyn Fn(usize) -> usize,
    pub has: &'a dyn Fn(&T, usize) -> bool,
    /// What a section object `k` keeps asks of the other objects.
    pub uses: &'a dyn Fn(usize, usize, Ask<'_>),
    /// What all that object `k` keeps asks, of itself too.
    pub whole: &'a dyn Fn(usize, &T, Ask<'_>),
}

/// What each object keeps from `roots` and from what the others ask of it.
pub fn settle<T: Send>(mut roots: Vec<Vec<usize>>, kept: &Kept<'_, T>) -> Result<Vec<T>, String> {
    let count = roots.len();
    let mut states: Vec<Option<T>> = (0..count).map(|_| None).collect();
    let mut rooted: Vec<Vec<bool>> = (0..count).map(|k| vec![false; (kept.sections)(k)]).collect();
    let mut read = rooted.clone();
    for (k, roots) in roots.iter().enumerate() {
        roots.iter().for_each(|&root| rooted[k][root] = true);
    }
    let mut again: Vec<usize> = (0..count).collect();
    let mut queued = vec![false; count];
    while !again.is_empty() {
        let found: Vec<Result<T, String>> = again.par_iter().map(|&k| (kept.keep)(k, &roots[k])).collect();
        for (&k, found) in again.iter().zip(found) {
            states[k] = Some(found?);
        }
        let mut next = Vec::new();
        for &k in &again {
            let mut ask = |j: usize, at: usize| {
                let kept_already = states[j].as_ref().is_some_and(|state| (kept.has)(state, at));
                if !kept_already && !std::mem::replace(&mut rooted[j][at], true) {
                    roots[j].push(at);
                    if !std::mem::replace(&mut queued[j], true) {
                        next.push(j);
                    }
                }
            };
            let Some(state) = states[k].as_ref() else {
                continue;
            };
            for section in 0..read[k].len() {
                if (kept.has)(state, section) && !std::mem::replace(&mut read[k][section], true) {
                    (kept.uses)(k, section, &mut ask);
                }
            }
            (kept.whole)(k, state, &mut ask);
        }
        next.iter().for_each(|&k| queued[k] = false);
        again = next;
    }
    Ok(states.into_iter().flatten().collect())
}
