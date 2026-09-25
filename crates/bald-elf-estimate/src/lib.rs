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

/// Sizes priced once for one command line's inputs, keyed by the address
/// range of that input slice. Large links consult the size of every input
/// several times during startup routing.
struct PrimedSizes {
    start: usize,
    bytes: Vec<u64>,
}

static PRIMED: std::sync::OnceLock<PrimedSizes> = std::sync::OnceLock::new();

/// Price every input of a long command line once, in parallel, so later
/// `input_size_estimate` calls on the same slice need no stat. Short command
/// lines keep direct pricing.
pub fn prime_input_sizes(inputs: &[Input]) {
    const MIN_INPUTS: usize = 256;
    // A thread costs more than hundreds of cached stats to create and tear
    // down, so give each at least this many inputs. Chrome-sized command
    // lines still use every worker; a few hundred inputs are priced here.
    const INPUTS_PER_WORKER: usize = 512;
    const MAX_WORKERS: usize = 16;
    if inputs.len() < MIN_INPUTS || PRIMED.get().is_some() {
        return;
    }
    let mut bytes = vec![0u64; inputs.len()];
    let workers = (inputs.len() / INPUTS_PER_WORKER).clamp(1, MAX_WORKERS);
    let chunk = inputs.len().div_ceil(workers);
    let price_chunk = |out: &mut [u64], inputs: &[Input]| {
        for (out, input) in out.iter_mut().zip(inputs) {
            *out = price(input);
        }
    };
    if workers == 1 {
        price_chunk(&mut bytes, inputs);
    } else {
        std::thread::scope(|scope| {
            for (out, inputs) in bytes.chunks_mut(chunk).zip(inputs.chunks(chunk)) {
                scope.spawn(move || price_chunk(out, inputs));
            }
        });
    }
    let _ = PRIMED.set(PrimedSizes {
        start: inputs.as_ptr() as usize,
        bytes,
    });
}

pub fn input_size_estimate(input: &Input) -> u64 {
    if let Some(primed) = PRIMED.get() {
        let offset = (input as *const Input as usize).wrapping_sub(primed.start);
        let index = offset / std::mem::size_of::<Input>();
        if offset.is_multiple_of(std::mem::size_of::<Input>())
            && let Some(&bytes) = primed.bytes.get(index)
        {
            return bytes;
        }
    }
    price(input)
}

fn price(input: &Input) -> u64 {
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

/// Whether a path names a shared library: `libfoo.so` or `libfoo.so.1.2`.
/// Every input passes through here, so objects and archives leave on their
/// last two bytes before any scan of the path.
#[inline]
fn names_shared_library(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.ends_with(b".o") || bytes.ends_with(b".a") {
        return false;
    }
    if bytes.ends_with(b".so") {
        return true;
    }
    // A versioned name, `libz.so.1.3`: look only within the file name.
    let name = bytes
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(bytes, |slash| &bytes[slash + 1..]);
    name.windows(4).any(|window| window == b".so.")
}

/// A direct input that is object work: a file that is not a shared library.
fn object_file(input: &Input) -> bool {
    matches!(&input.kind, InputKind::File(path) if !names_shared_library(path))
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
    // A shared library named by path is a library to link against like any
    // `-l`, not object work: only its dynamic symbols are read.
    let (mut direct_files, mut dynamic_libraries) = (0usize, 0usize);
    for input in inputs {
        let library = match &input.kind {
            InputKind::Lib(_) | InputKind::Framework(_) => true,
            InputKind::File(path) if names_shared_library(path) => true,
            InputKind::File(_) => {
                direct_files += 1;
                false
            }
        };
        if library && !input.link_static && !input.whole_archive {
            dynamic_libraries += 1;
        }
    }
    let mut small_dynamic_link =
        is_small_dynamic_link(inputs.len(), direct_files, dynamic_libraries, 0);
    let mut direct_file_bytes = 0u64;
    let mut total = 0u64;
    let mut head_bytes = 0u64;
    let mut priced = 0usize;
    for input in inputs {
        let bytes = input_size_estimate(input);
        if object_file(input) {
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

#[cfg(test)]
mod tests {
    use super::names_shared_library;

    #[test]
    fn shared_libraries_named_by_path_are_recognized() {
        for path in ["libbig.so", "/usr/lib/libc.so.6", "dir/libz.so.1.3.1"] {
            assert!(names_shared_library(path), "{path}");
        }
        for path in [
            "main.o",
            "libfoo.a",
            "/tmp/x.so.d/main.o",
            "crtbeginS.o",
            "notes.sol",
        ] {
            assert!(!names_shared_library(path), "{path}");
        }
    }
}
