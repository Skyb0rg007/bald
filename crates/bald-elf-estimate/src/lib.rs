use bald_args_types as args;
use bald_pool as pool;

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

const SMALL_DYNAMIC_MAX_INPUTS: usize = 96;
const SMALL_DYNAMIC_MIN_DIRECT_FILES: usize = 8;
const SMALL_DYNAMIC_MIN_LIBRARIES: usize = 4;
pub const SMALL_DYNAMIC_MAX_DIRECT_BYTES: u64 = 4 << 20;

pub fn is_small_dynamic_link(
    inputs: usize,
    direct_files: usize,
    dynamic_libraries: usize,
    direct_file_bytes: u64,
) -> bool {
    inputs <= SMALL_DYNAMIC_MAX_INPUTS
        && direct_files >= SMALL_DYNAMIC_MIN_DIRECT_FILES
        && dynamic_libraries >= SMALL_DYNAMIC_MIN_LIBRARIES
        && direct_file_bytes < SMALL_DYNAMIC_MAX_DIRECT_BYTES
}

pub fn input_size_estimate(input: &bald_args_types::Input) -> u64 {
    const LIB_NOMINAL: u64 = 2 << 20;
    match &input.kind {
        bald_args_types::InputKind::File(path) => std::fs::metadata(path)
            .map(|metadata| metadata.len())
            .unwrap_or(LIB_NOMINAL),
        bald_args_types::InputKind::Lib(_) | bald_args_types::InputKind::Framework(_) => LIB_NOMINAL,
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
    const ENDPOINT_INPUTS: usize = 32;
    const MIN_HEAD_MEAN_BYTES: u64 = 32 << 10;

    // The rescue sits behind the complete production table. In particular,
    // it must not turn the measured moderate 4 -> 8 band into 4 -> 12.
    if pool::declines_archive_rescue(inputs, Some(current_bytes))
        || inputs < 16
        || head_inputs == 0
        || head_bytes < (head_inputs as u64).saturating_mul(MIN_HEAD_MEAN_BYTES)
    {
        return None;
    }

    // At 64 inputs or fewer the first and last 32 cover the whole command;
    // use the already-priced raw total so overlapping inputs are not counted
    // twice. Longer commands need at most 32 additional tail metadata probes.
    let endpoint_bytes = if inputs <= 2 * ENDPOINT_INPUTS {
        prefix_raw_bytes
    } else {
        (inputs - ENDPOINT_INPUTS..inputs).fold(head_bytes, |total, index| {
            total.saturating_add(price_input(index))
        })
    };
    (endpoint_bytes >= pool::SMT_LINK_BYTES).then_some(endpoint_bytes)
}

pub fn input_bytes_estimate(args: &args::Args, allow_archive_rescue: bool) -> InputEstimate {
    // Price the link in bytes, stopping as soon as the answer is decided.
    //
    // This used to give up entirely past eight inputs, on the theory that the
    // count alone then says the link is not small. It does not. A Rust link is
    // a few dozen inputs of which the rlibs are megabytes each, so ripgrep's
    // 74 inputs scored `74 / INPUTS_PER_THREAD` = 4 workers — for a link that
    // pulls 58 MB out of its archives and emits 27 MB. Every phase ran at
    // x3-5 cpus where the same binary reaches x10-14 on a link the count
    // happens to size correctly.
    //
    // Measured on that link, interleaved n=21 with the box settled:
    //
    //   pool of 4 (old)   min 26.26 ms   p25 28.85 ms
    //   pool of 16 (new)  min 21.52 ms   p25 22.87 ms
    //   wild              min 20.12 ms   p25 22.44 ms
    //
    // which is the difference between losing to wild by a third on this shape
    // of link and drawing with it.
    //
    // The cost is bounded from both ends: a large link crosses the threshold
    // within a few stats and returns at once, and a small one runs out of
    // inputs first. Only many-small-inputs links reach the cap, and they pay
    // roughly a microsecond per stat — against a pool decision worth
    // milliseconds — on inodes `expand_inputs` is about to open anyway.
    const MAX_STATS: usize = 64;
    const ENDPOINT_INPUTS: usize = 32;
    let two_direct_files = args.inputs.len() == 2
        && matches!(args.inputs[0].kind, bald_args_types::InputKind::File(_))
        && matches!(args.inputs[1].kind, bald_args_types::InputKind::File(_));
    // A compiler-driver link can name a handful of tiny objects followed by
    // many dynamic libraries. The generic estimate deliberately prices each
    // unresolved `-l` at 2 MiB, but that is a conservative search-cost proxy,
    // not parallel object work. On such links it can manufacture a byte-large
    // estimate and select the host's entire physical-core pool. Keep enough
    // syntactic context to recognize this class after the real file bytes are
    // known. Static/whole-archive work is excluded by counting only ordinary
    // dynamic-library references.
    let direct_files = args
        .inputs
        .iter()
        .filter(|input| matches!(input.kind, bald_args_types::InputKind::File(_)))
        .count();
    let dynamic_libraries = args
        .inputs
        .iter()
        .filter(|input| {
            matches!(
                input.kind,
                bald_args_types::InputKind::Lib(_) | bald_args_types::InputKind::Framework(_)
            ) && !input.link_static
                && !input.whole_archive
        })
        .count();
    let mut small_dynamic_link =
        is_small_dynamic_link(args.inputs.len(), direct_files, dynamic_libraries, 0);
    let mut direct_file_bytes = 0u64;
    let mut total = 0u64;
    let mut head_bytes = 0u64;
    let mut priced = 0usize;
    for input in &args.inputs {
        let bytes = input_size_estimate(input);
        if matches!(input.kind, bald_args_types::InputKind::File(_)) {
            direct_file_bytes = direct_file_bytes.saturating_add(bytes);
            if direct_file_bytes >= SMALL_DYNAMIC_MAX_DIRECT_BYTES {
                small_dynamic_link = false;
            }
        }
        total = total.saturating_add(bytes);
        if priced < ENDPOINT_INPUTS {
            head_bytes = head_bytes.saturating_add(bytes);
        }
        priced += 1;
        // Decided — the byte-large SMT class cannot be undone by any
        // remaining input, so further metadata probes cannot affect sizing.
        if total >= pool::SMT_LINK_BYTES && !small_dynamic_link {
            return InputEstimate {
                bytes: Some(total),
                prefer_known_len: total > priced as u64 * bald_input_load::SMALL_READ_LIMIT,
                two_direct_files,
                small_dynamic_link: false,
            };
        }
        if priced == MAX_STATS && !small_dynamic_link {
            break;
        }
    }
    // Stopped at the cap without deciding: scale the sample to the whole list
    // rather than report a total that is missing most of the inputs.
    let prefix_raw_bytes = total;
    let prefer_known_len = priced > 0 && total > priced as u64 * bald_input_load::SMALL_READ_LIMIT;
    if priced > 0 && priced < args.inputs.len() {
        total = total / priced as u64 * args.inputs.len() as u64;
    }
    if allow_archive_rescue
        && let Some(endpoint_bytes) = archive_rescue_estimate(
            args.inputs.len(),
            total,
            prefix_raw_bytes,
            head_bytes,
            priced.min(ENDPOINT_INPUTS),
            |index| input_size_estimate(&args.inputs[index]),
        )
    {
        total = endpoint_bytes;
    }
    InputEstimate {
        bytes: Some(total),
        prefer_known_len,
        two_direct_files,
        small_dynamic_link: small_dynamic_link && priced == args.inputs.len(),
    }
}
