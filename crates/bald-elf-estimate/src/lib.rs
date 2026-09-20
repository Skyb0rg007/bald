use bald_args_common::{Input, InputKind};
use bald_performance_policy::estimate::PRODUCTION as ESTIMATE_POLICY;
use bald_pool_policy::PRODUCTION as POOL_POLICY;

/// Rough total size of the link's inputs, for sizing the worker pool, or
/// `None` when there are too many to price without paying for the stats.
///
/// Only the direct paths are stat'd; a `-l` is charged a nominal 2 MB rather
/// than resolved, because resolving it means the library-search probes that
/// `expand_inputs` is about to do anyway. The estimate only has to answer
/// "is this link small", and it errs upward, so a mis-priced `-l` gives the
/// link MORE threads rather than fewer.
#[derive(Clone, Copy)]
pub struct InputEstimate {
    pub bytes: Option<u64>,
    pub prefer_known_len: bool,
    pub two_direct_files: bool,
    pub small_dynamic_link: bool,
}

pub fn is_small_dynamic_link(
    inputs: usize,
    direct_files: usize,
    dynamic_libraries: usize,
    direct_file_bytes: u64,
) -> bool {
    ESTIMATE_POLICY.small_dynamic_link(inputs, direct_files, dynamic_libraries, direct_file_bytes)
}

pub fn input_size_estimate(input: &Input) -> u64 {
    match &input.kind {
        InputKind::File(path) => std::fs::metadata(path.as_ref())
            .map(|metadata| metadata.len())
            .unwrap_or_else(|_| ESTIMATE_POLICY.nominal_library_bytes()),
        InputKind::Lib(_) | InputKind::Framework(_) => ESTIMATE_POLICY.nominal_library_bytes(),
    }
}

pub fn archive_rescue_estimate(
    inputs: usize,
    current_bytes: u64,
    prefix_raw_bytes: u64,
    head_bytes: u64,
    head_inputs: usize,
    mut price_input: impl FnMut(usize) -> u64,
) -> Option<u64> {
    // The rescue sits behind the complete production table. In particular,
    // it must not turn the measured moderate 4 -> 8 band into 4 -> 12.
    if POOL_POLICY.declines_archive_rescue(bald_pool_policy::Workload {
        command_inputs: inputs,
        estimated_bytes: Some(current_bytes),
    }) || !ESTIMATE_POLICY.archive_rescue_candidate(inputs, head_bytes, head_inputs)
    {
        return None;
    }

    // At 64 inputs or fewer the first and last 32 cover the whole command;
    // use the already-priced raw total so overlapping inputs are not counted
    // twice. Longer commands need at most 32 additional tail metadata probes.
    let endpoint_inputs = ESTIMATE_POLICY.endpoint_inputs();
    let endpoint_bytes = if ESTIMATE_POLICY.endpoints_cover_command(inputs) {
        prefix_raw_bytes
    } else {
        (inputs - endpoint_inputs..inputs).fold(head_bytes, |total, index| {
            total.saturating_add(price_input(index))
        })
    };
    POOL_POLICY
        .is_byte_large(endpoint_bytes)
        .then_some(endpoint_bytes)
}

pub fn input_bytes_estimate(inputs: &[Input], allow_archive_rescue: bool) -> InputEstimate {
    // Estimate bytes as well as input count: a few archives may expand into
    // substantial parallel work. Stop once the policy threshold is decided
    // or the stat budget is exhausted.
    let two_direct_files = inputs.len() == 2
        && matches!(inputs[0].kind, InputKind::File(_))
        && matches!(inputs[1].kind, InputKind::File(_));
    // A compiler-driver link can name a handful of tiny objects followed by
    // many dynamic libraries. The generic estimate deliberately prices each
    // unresolved `-l` at 2 MiB, but that is a conservative search-cost proxy,
    // not parallel object work. On such links it can manufacture a byte-large
    // estimate and select the host's entire physical-core pool. Keep enough
    // syntactic context to recognize this class after the real file bytes are
    // known. Static/whole-archive work is excluded by counting only ordinary
    // dynamic-library references.
    let direct_files = inputs
        .iter()
        .filter(|input| matches!(input.kind, InputKind::File(_)))
        .count();
    let dynamic_libraries = inputs
        .iter()
        .filter(|input| {
            matches!(input.kind, InputKind::Lib(_) | InputKind::Framework(_))
                && !input.link_static
                && !input.whole_archive
        })
        .count();
    let mut small_dynamic_link =
        is_small_dynamic_link(inputs.len(), direct_files, dynamic_libraries, 0);
    let mut direct_file_bytes = 0u64;
    let mut total = 0u64;
    let mut head_bytes = 0u64;
    let mut priced = 0usize;
    for input in inputs {
        let bytes = input_size_estimate(input);
        if matches!(input.kind, InputKind::File(_)) {
            direct_file_bytes = direct_file_bytes.saturating_add(bytes);
            if !ESTIMATE_POLICY.small_dynamic_direct_bytes(direct_file_bytes) {
                small_dynamic_link = false;
            }
        }
        total = total.saturating_add(bytes);
        if priced < ESTIMATE_POLICY.endpoint_inputs() {
            head_bytes = head_bytes.saturating_add(bytes);
        }
        priced += 1;
        // Decided — the byte-large SMT class cannot be undone by any
        // remaining input, so further metadata probes cannot affect sizing.
        if POOL_POLICY.is_byte_large(total) && !small_dynamic_link {
            return InputEstimate {
                bytes: Some(total),
                prefer_known_len: bald_performance_policy::input::PRODUCTION
                    .prefer_known_lengths(total, priced),
                two_direct_files,
                small_dynamic_link: false,
            };
        }
        if priced == ESTIMATE_POLICY.max_stats() && !small_dynamic_link {
            break;
        }
    }
    // Stopped at the cap without deciding: scale the sample to the whole list
    // rather than report a total that is missing most of the inputs.
    let prefix_raw_bytes = total;
    let prefer_known_len =
        bald_performance_policy::input::PRODUCTION.prefer_known_lengths(total, priced);
    if priced > 0 && priced < inputs.len() {
        total = total / priced as u64 * inputs.len() as u64;
    }
    if allow_archive_rescue
        && let Some(endpoint_bytes) = archive_rescue_estimate(
            inputs.len(),
            total,
            prefix_raw_bytes,
            head_bytes,
            priced.min(ESTIMATE_POLICY.endpoint_inputs()),
            |index| input_size_estimate(&inputs[index]),
        )
    {
        total = endpoint_bytes;
    }
    InputEstimate {
        bytes: Some(total),
        prefer_known_len,
        two_direct_files,
        small_dynamic_link: small_dynamic_link && priced == inputs.len(),
    }
}
