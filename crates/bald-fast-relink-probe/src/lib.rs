//! Read-only warm-relink cache probes shared by linker backends.

use bald_args_common::{Input, InputKind};
use bald_fast_relink_cache::fast_relink;
use bald_fast_relink_plan::FastVerdict;
use bald_input_cache_state::CacheRead;
use std::borrow::Cow;

pub fn direct_input_paths<'view, 'arg: 'view>(
    inputs: &'view [Input<'arg>],
) -> impl Iterator<Item = &'arg str> + 'view {
    inputs
        .iter()
        .filter_map(|input| match (&input.kind, input.direct) {
            (InputKind::File(Cow::Borrowed(path)), true) => Some(*path),
            _ => None,
        })
}

pub fn cached_fast_relink(cache: CacheRead<'_>, inputs: &[Input<'_>]) -> FastVerdict {
    fast_relink(cache, &|| direct_input_paths(inputs).collect())
}
