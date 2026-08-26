use anyhow::Result;
use bald_args_common::InputKind;
use bald_args_elf::LinkArgs;
use bald_elf_estimate::{InputEstimate, input_size_estimate};
use bald_input_storage as input_storage;
use bald_input_types::FileRef;
use bald_output as output;
use bald_pool as pool;
use rayon::prelude::*;

#[inline]
pub fn configure_compact_wide_arena(
    args: &LinkArgs<'_>,
    estimate: InputEstimate,
    expansion_workers: usize,
) {
    input_storage::configure_compact_wide_arena(
        expansion_workers > 32
            && args.common.inputs.len() <= 64
            && estimate
                .bytes
                .is_some_and(|bytes| bytes < pool::SMALL_LINK_BYTES),
    );
}

pub fn start_layout_prepopulate(
    args: &LinkArgs<'_>,
    link_workers: usize,
) -> Result<Option<output::LayoutPrepopulate>> {
    input_storage::configure_random_mmap_input(false);
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        let sizes: Vec<u64> = args.common.inputs.iter().map(input_size_estimate).collect();
        let total = sizes.iter().copied().sum::<u64>();
        let head = sizes.iter().take(64).copied().sum::<u64>();
        let tail = sizes.iter().rev().take(96).copied().sum::<u64>();
        eprintln!(
            "layout.prepopulate-shape: inputs={} gc={} total_bytes={} head64_bytes={} tail96_bytes={}",
            args.common.inputs.len(),
            args.gc_sections,
            total,
            head,
            tail,
        );
    }
    if !cfg!(target_os = "linux") || args.common.relocatable {
        return Ok(None);
    }
    let configured = std::env::var("BALD_LAYOUT_PREPOPULATE_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let mib = match configured {
        Some(0) => return Ok(None),
        Some(mib) => mib,
        None => {
            if let Some(mib) = compact_layout_prepopulate_mib(args) {
                mib
            } else if args.common.inputs.len() < 200 {
                let Some(mib) = moderate_gc_prepopulate_mib(args) else {
                    return Ok(None);
                };
                mib
            } else {
                // Starting early reserves disk space and adds faulting traffic to
                // every phase. It pays when a long many-object layout can hide
                // the faults of a substantial output. Rust compiler-driver links
                // put their runtime and standard-library archives at the command
                // tail, so the final 96 inputs distinguish the applications with
                // enough output work far better than the old first-64 sample.
                // Only a positive endpoint gate pays to price the middle.
                let mut head_input_bytes = 0u64;
                if let Some(total_input_bytes) =
                    layout_prepopulate_input_bytes(args.common.inputs.len(), |index| {
                        let bytes = input_size_estimate(&args.common.inputs[index]);
                        if index < 64 {
                            head_input_bytes = head_input_bytes.saturating_add(bytes);
                        }
                        bytes
                    })
                {
                    layout_prepopulate_mib_for_shape(
                        args.common.inputs.len(),
                        total_input_bytes,
                        head_input_bytes,
                    )
                } else {
                    let Some(mib) = moderate_gc_prepopulate_mib(args) else {
                        return Ok(None);
                    };
                    mib
                }
            }
        }
    };
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        eprintln!("layout.prepopulate-mib: {mib}");
    }
    // At this point the predicted mapping is large enough that output-order
    // copying no longer resembles archive-order input access. Disable input
    // readahead, and spend otherwise-idle layout cores prefaulting more of the
    // output. Smaller links retain the established paging and width choices.
    let streaming_write = mib >= 512;
    let prepopulate_workers = if mib == 1024 {
        // Mid-sized compiler-driver outputs have enough independent faulting
        // work to keep 20 threads busy. Giant outputs retain 16: spending
        // more cores there competes with layout while buying no earlier
        // completion of the much longer reservation.
        20
    } else if streaming_write {
        16
    } else {
        link_workers.min(8)
    };
    let prepared =
        output::LayoutPrepopulate::start(&args.common.output, mib << 20, prepopulate_workers)?;
    input_storage::configure_random_mmap_input(streaming_write && prepared.is_some());
    Ok(prepared)
}

/// A small command can still hide a substantial output behind either Rust's
/// many GC-able rlibs or a few enormous C++ archives. These shapes need much
/// tighter reservations than the giant-output route's 512-MiB floor.
const COMPACT_GC_MAX_INPUTS: usize = 176;
const COMPACT_ARCHIVE_MAX_INPUTS: usize = 100;

pub fn compact_layout_prepopulate_mib(args: &LinkArgs<'_>) -> Option<usize> {
    const GENERAL_MIN_INPUTS: usize = 200;
    if args.common.inputs.len() >= GENERAL_MIN_INPUTS {
        return None;
    }

    if args.gc_sections {
        if args.common.inputs.len() > COMPACT_GC_MAX_INPUTS {
            return None;
        }
        let total_bytes = args.common.inputs.iter().fold(0u64, |bytes, input| {
            bytes.saturating_add(input_size_estimate(input))
        });
        return compact_gc_prepopulate_mib(args.common.inputs.len(), total_bytes);
    }

    if args.common.inputs.len() > COMPACT_ARCHIVE_MAX_INPUTS {
        return None;
    }

    // Non-GC links are much less predictable: H2O carries 152 MiB of direct
    // input but emits only 15 MiB. Restrict this route to explicit large
    // archives, the common shape shared by Doxygen, Cppcheck and Aria2. Path
    // checks are free of metadata traffic; only `.a` inputs are stat'd.
    let archive_bytes = args.common.inputs.iter().fold(0u64, |bytes, input| {
        let InputKind::File(path) = &input.kind else {
            return bytes;
        };
        if !std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "a")
        {
            return bytes;
        }
        bytes.saturating_add(
            std::fs::metadata(path)
                .map(|metadata| metadata.len())
                .unwrap_or(0),
        )
    });
    compact_archive_prepopulate_mib(archive_bytes)
}

pub fn compact_gc_prepopulate_mib(inputs: usize, total_input_bytes: u64) -> Option<usize> {
    const MIN_TOTAL_BYTES: u64 = 64 << 20;
    if inputs > COMPACT_GC_MAX_INPUTS || total_input_bytes < MIN_TOTAL_BYTES {
        return None;
    }
    let headroom = if total_input_bytes < 96 << 20 {
        8 << 20
    } else {
        16 << 20
    };
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(headroom)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(32, 192) as usize)
}

/// GC links just above the compact route can still emit 100-140 MiB while
/// missing the giant route's runtime-tail gate. The restored application
/// corpus has five such links: their direct input volume predicts the output
/// tightly, and their extraction/layout work is long enough to hide a bounded
/// reservation. Keep this as a fallback after both established routes decline
/// so it cannot resize an already-covered population.
pub fn moderate_gc_prepopulate_mib(args: &LinkArgs<'_>) -> Option<usize> {
    if !args.gc_sections {
        return None;
    }
    let inputs = args.common.inputs.len();
    let (mut total_input_bytes, head_input_bytes) = if (177..200).contains(&inputs) {
        // The four compact misses have dense direct objects at the front;
        // nearby Delta/Kondo-sized links fail this endpoint without pricing
        // their remaining inputs.
        let head = args
            .common
            .inputs
            .iter()
            .take(64)
            .fold(0u64, |total, input| {
                total.saturating_add(input_size_estimate(input))
            });
        if head < 96 << 20 {
            return None;
        }
        (head, head)
    } else if (300..=512).contains(&inputs) {
        // The established giant route already accepts tails of 128 MiB or
        // more. Fnm sits immediately below it; a 112-MiB lower bound keeps
        // this fallback away from sparse-runtime commands.
        let tail = args
            .common
            .inputs
            .iter()
            .rev()
            .take(96)
            .fold(0u64, |total, input| {
                total.saturating_add(input_size_estimate(input))
            });
        if !(112 << 20..128 << 20).contains(&tail) {
            return None;
        }
        (tail, 0)
    } else {
        return None;
    };
    for (index, input) in args.common.inputs.iter().enumerate() {
        if (177..200).contains(&inputs) && index < 64
            || (300..=512).contains(&inputs) && index >= inputs - 96
        {
            continue;
        }
        total_input_bytes = total_input_bytes.saturating_add(input_size_estimate(input));
    }
    moderate_gc_prepopulate_mib_for_shape(inputs, total_input_bytes, head_input_bytes)
}

pub fn moderate_gc_prepopulate_mib_for_shape(
    inputs: usize,
    total_input_bytes: u64,
    head_input_bytes: u64,
) -> Option<usize> {
    const MIN_INPUTS: usize = COMPACT_GC_MAX_INPUTS + 1;
    const MAX_INPUTS: usize = 512;
    const MIN_TOTAL_BYTES: u64 = 320 << 20;
    if !(MIN_INPUTS..=MAX_INPUTS).contains(&inputs) || total_input_bytes < MIN_TOTAL_BYTES {
        return None;
    }
    // A nearly empty front is the fnm shape: one quarter of total input is
    // already an accurate output estimate. Dense-front links need another
    // 24 MiB to cover their observed 29-31% output ratio. Sixteen-MiB buckets
    // bound both the unused truncate tail and sensitivity to input drift.
    let headroom = if head_input_bytes <= 8 << 20 {
        8 << 20
    } else {
        24 << 20
    };
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(headroom)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(112, 192) as usize)
}

pub fn compact_archive_prepopulate_mib(archive_bytes: u64) -> Option<usize> {
    const MIN_ARCHIVE_BYTES: u64 = 192 << 20;
    if archive_bytes < MIN_ARCHIVE_BYTES {
        return None;
    }
    let predicted_mib = archive_bytes
        .saturating_div(4)
        .saturating_add(48 << 20)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(80, 192) as usize)
}

pub fn late_sparse_prepopulate_mib(
    files: usize,
    total_file_bytes: u64,
    live_file_bytes: u64,
) -> Option<usize> {
    (files >= 256
        && total_file_bytes >= 96 << 20
        && (24 << 20..=64 << 20).contains(&live_file_bytes))
    .then_some(64)
}

pub fn early_sparse_prepopulate_mib(
    exact_liveness: bool,
    files: usize,
    total_file_bytes: u64,
    live_file_bytes: u64,
) -> Option<usize> {
    (exact_liveness
        && files >= 256
        && total_file_bytes >= 96 << 20
        && (24 << 20..=32 << 20).contains(&live_file_bytes))
    .then_some(50)
}

pub fn live_file_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            obj.sections
                .iter()
                .enumerate()
                .filter(|(si, _)| {
                    !discarded[fi]
                        .as_ref()
                        .is_some_and(|mask| mask.get(*si).copied().unwrap_or(false))
                })
                .filter(|(_, shdr)| {
                    !matches!(
                        shdr.sh_type,
                        bald_elf::SHT_NULL
                            | bald_elf::SHT_NOBITS
                            | bald_elf::SHT_SYMTAB
                            | bald_elf::SHT_STRTAB
                            | bald_elf::SHT_REL
                            | bald_elf::SHT_RELA
                            | bald_elf::SHT_GROUP
                            | bald_elf::SHT_SYMTAB_SHNDX
                            | bald_elf::SHT_LLVM_ADDRSIG
                    )
                })
                .map(|(_, shdr)| shdr.sh_size)
                .sum::<u64>()
        })
        .sum()
}

pub fn layout_prepopulate_input_bytes(
    inputs: usize,
    mut price_input: impl FnMut(usize) -> u64,
) -> Option<u64> {
    const MIN_INPUTS: usize = 200;
    const ENDPOINT_INPUTS: usize = 96;
    const MIN_TAIL_BYTES: u64 = 128 << 20;
    // The smallest measured winner (cargo-insta) prices at 219 MiB after its
    // captured output is excluded. Below this point the 512-MiB minimum
    // reservation can exceed the entire input by several times: the canonical
    // Rust-debug link has only 160 MiB and produces 49 MiB, so speculative
    // faulting dominates its otherwise 40-ms link.
    const MIN_TOTAL_BYTES: u64 = 192 << 20;
    if inputs < MIN_INPUTS {
        return None;
    }
    let tail_start = inputs - ENDPOINT_INPUTS;
    let tail_bytes = (tail_start..inputs).fold(0u64, |bytes, index| {
        bytes.saturating_add(price_input(index))
    });
    if tail_bytes < MIN_TAIL_BYTES {
        return None;
    }
    let total_bytes = (0..tail_start).fold(tail_bytes, |bytes, index| {
        bytes.saturating_add(price_input(index))
    });
    (total_bytes >= MIN_TOTAL_BYTES).then_some(total_bytes)
}

/// Giant Rust outputs measured 27-34% of their direct input volume. Use 3/8
/// plus a little headroom, then round coarsely so sampling noise does not leave
/// the serialized tail unfaulted. Bounds limit transient disk and VM work.
pub fn layout_prepopulate_mib(total_input_bytes: u64) -> usize {
    const BUCKET_MIB: u64 = 256;
    const MIN_MIB: u64 = 512;
    const MAX_MIB: u64 = 2048;
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(total_input_bytes.saturating_div(8))
        .saturating_add(32 << 20)
        .div_ceil(1 << 20);
    let bucketed = predicted_mib
        .div_ceil(BUCKET_MIB)
        .saturating_mul(BUCKET_MIB)
        .clamp(MIN_MIB, MAX_MIB);
    // The 1.25-GiB estimate is a consistent overprediction for the middle
    // compiler-driver class: layout finishes at roughly 0.75-0.85 GiB, so
    // the last quarter only creates faulting and truncation work. Keep the
    // next lower bucket; truly giant links land at 1.5 GiB or above.
    if bucketed == 1280 {
        1024
    } else {
        bucketed as usize
    }
}

pub fn layout_prepopulate_mib_for_shape(
    inputs: usize,
    total_input_bytes: u64,
    head_input_bytes: u64,
) -> usize {
    // A moderate Rust command whose direct objects are almost absent from
    // the front sample can still trip the runtime-tail gate through large
    // archives. On cargo-udeps the generic 512-MiB minimum finished faulting
    // before layout, then synchronously discarded 435 MiB while shrinking to
    // the real 77.2-MiB output (55-64 ms in ftruncate). This sparse-front
    // class measures near one eighth of direct input volume; two aligned MiB
    // of headroom covers its output without manufacturing that truncation
    // tail. Keep giant commands on the generic volume model: the same sparse
    // front can precede a genuinely huge body.
    const FRONT_SPARSE_MAX_BYTES: u64 = 1 << 20;
    if (300..500).contains(&inputs) && head_input_bytes <= FRONT_SPARSE_MAX_BYTES {
        total_input_bytes
            .div_ceil(8 << 20)
            .saturating_add(2)
            .next_multiple_of(2)
            .clamp(80, 128) as usize
    } else {
        layout_prepopulate_mib(total_input_bytes)
    }
}

pub fn build_primed_route_pool(workers: usize) -> anyhow::Result<rayon::ThreadPool> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()?;
    // Local pools may return from `build` before every worker is ready.
    pool.broadcast(|_| ());
    Ok(pool)
}
