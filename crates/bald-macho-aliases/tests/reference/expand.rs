//! Frozen touched-name closure from b65004f58.
use rustc_hash::FxHashSet;

pub fn expand_names<'a>(names: &mut FxHashSet<&'a [u8]>, aliases: &'a [(String, String)]) {
    loop {
        let before = names.len();
        for (real, alias) in aliases {
            if names.contains(real.as_bytes()) {
                names.insert(alias.as_bytes());
            }
        }
        if names.len() == before {
            break;
        }
    }
}
