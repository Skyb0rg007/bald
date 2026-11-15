//! Reuse an archive-selection answer across rounds of one patch.
use rustc_hash::FxHashSet;
use std::hash::{Hash as _, Hasher as _};

/// The last question and answer; the loaded generation separates links.
static ANSWERED: std::sync::Mutex<Option<(u64, Result<(), String>)>> = std::sync::Mutex::new(None);

/// Equal generations, risky names and edited keys must ask the same archive proof.
/// Debug builds recheck a hit while holding the same lock as a cache miss.
pub fn check<'a>(
    generation: [u8; 16],
    risky: &FxHashSet<u64>,
    edited: impl Iterator<Item = &'a str>,
    check: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let asked = {
        let (mut names, mut keys): (Vec<u64>, Vec<&str>) = (risky.iter().copied().collect(), edited.collect());
        names.sort_unstable();
        keys.sort_unstable();
        let mut hasher = rustc_hash::FxHasher::default();
        (generation, names, keys).hash(&mut hasher);
        hasher.finish()
    };
    let mut answers = ANSWERED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let answer = match answers.as_ref().filter(|(question, _)| *question == asked) {
        Some((_, answer)) => {
            debug_assert_eq!(*answer, check());
            answer.clone()
        }
        None => check(),
    };
    *answers = Some((asked, answer.clone()));
    drop(answers);
    answer
}
