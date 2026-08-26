//! Read-only warm-relink cache probes shared by linker backends.

use bald_args_common::{Input, InputKind};
pub use bald_fast_relink_cache::FastVerdict;
use bald_fast_relink_cache::fast_relink;

pub fn direct_input_paths(inputs: &[Input]) -> impl Iterator<Item = &'static str> + '_ {
    inputs
        .iter()
        .filter_map(|input| match (&input.kind, input.direct) {
            (InputKind::File(path), true) => Some(*path),
            _ => None,
        })
}

pub fn cached_fast_relink(inputs: &[Input]) -> FastVerdict {
    fast_relink(&|| direct_input_paths(inputs).collect())
}
