//! Read-only warm-relink cache probes shared by linker backends.

use bald_args_common::{Input, InputKind};
use bald_input_cache as cache;

pub fn direct_input_paths(inputs: &[Input]) -> impl Iterator<Item = &'static str> + '_ {
    inputs
        .iter()
        .filter_map(|input| match (&input.kind, input.direct) {
            (InputKind::File(path), true) => Some(*path),
            _ => None,
        })
}

pub fn cached_fast_relink(inputs: &[Input]) -> cache::FastVerdict {
    cache::fast_relink(&|| direct_input_paths(inputs).collect())
}
