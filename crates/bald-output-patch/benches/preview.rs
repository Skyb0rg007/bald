//! Read batches only: image construction, validation and result destruction
//! are outside the timer. Result and temporary allocations are timed.
use bald_input_cache_patch::{PatchFile, PatchMode, PatchPlan, PatchSec};
use bald_input_patch_spans::PatchWindow;
use bald_output_patch::preview::Preview;
use std::{
    hint::black_box,
    ops::Range,
    time::{Duration, Instant},
};

fn image(size: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; 0x200 + size];
    bytes[..0x200].fill(0);
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    let mut put = |at, width, value| {
        bald_test_support_base::bytes::write_word(&mut bytes, at, width, value, false)
    };
    for (at, width, value) in [
        (18, 2, 62),
        (40, 8, 64),
        (58, 2, 64),
        (60, 2, 3),
        (62, 2, 2),
        (128, 4, 1),
        (132, 4, 1),
        (136, 8, 6),
        (152, 8, 0x200),
        (160, 8, size as u64),
        (196, 4, 3),
        (216, 8, 0x100),
        (224, 8, 7),
    ] {
        put(at, width, value);
    }
    bytes[0x100..0x107].copy_from_slice(b"\0.text\0");
    bytes
}

fn plan(size: usize, windows: Vec<PatchWindow>) -> PatchPlan {
    PatchPlan {
        lld: false,
        repairs: Vec::new(),
        originals: Vec::new(),
        code_rewrites: Vec::new(),
        build_id: None,
        files: vec![PatchFile {
            protected_tails: Vec::new(),
            route_changes: Vec::new(),
            member_drifts: None,
            branches_changed: false,
            symbol_sizes_changed: false,
            path: "edit.o".into(),
            data: (0..size).map(|i| (i * 17) as u8).collect::<Vec<_>>().into(),
            input_size: size as u64,
            secs: vec![PatchSec {
                out_off: Some(0x200),
                size: size as u64,
                src_off: 0,
                mode: PatchMode::Window {
                    windows: windows.into(),
                    zero_to: 0,
                },
                sechash_field_off: None,
                new_sechash: 0,
                winhash_field_off: None,
                new_winhash: 0,
            }],
            drifted: Vec::new(),
            symsize_commits: Vec::new(),
            note_size_off: 0,
            note_mtime_off: 0,
            note_chash_off: 0,
            entry_mtime_off: 0,
            new_chash: 0,
            new_patch_check: 0,
            additional_checks: Vec::new(),
            key_renames: Vec::new(),
            verified_time: None,
        }],
    }
}

fn queries(case: &str, count: usize, size: usize) -> Vec<Range<usize>> {
    if let Some(count) = case.strip_prefix("ops") {
        let count: usize = count.parse().unwrap();
        return (0..64)
            .map(|i| {
                let start = 0x200 + (i * 811 % count) * 128;
                start..start + 4
            })
            .collect();
    }
    if matches!(case, "whole" | "whole-empty" | "whole-single" | "covered") {
        return std::iter::once(0x200..0x200 + size).collect();
    }
    (0..64)
        .map(|i| {
            let start = 0x200 + (i * 811 % count.max(1)) * 16;
            match case {
                "gap" | "empty" => start + 8..start + 12,
                "cross" => start + 4..start + 12,
                _ => start..start + 4,
            }
        })
        .collect()
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("hit");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let count = match case {
        "single" | "whole-single" | "covered" | "linear" => 1,
        "small" => 16,
        "empty" | "whole-empty" | "ops32" | "ops64" | "ops65" | "ops128" => 0,
        _ => 65_536,
    };
    let size = count.max(65_536) * 16;
    let windows = (0..count)
        .map(|i| PatchWindow {
            start: i * 16,
            end: if case == "covered" { size } else { i * 16 + 8 },
        })
        .collect();
    let image = image(size);
    let mut plan = plan(size, windows);
    if let Some(count) = case.strip_prefix("ops") {
        let count: usize = count.parse().unwrap();
        plan.files[0].secs = (0..count)
            .map(|i| PatchSec {
                out_off: Some(0x200 + i as u64 * 128),
                size: 128,
                src_off: i * 128,
                mode: PatchMode::Window {
                    windows: Vec::new().into(),
                    zero_to: 0,
                },
                sechash_field_off: None,
                new_sechash: 0,
                winhash_field_off: None,
                new_winhash: 0,
            })
            .collect();
    }
    let queries = queries(case, count, size);
    let preview = Preview::for_reads(
        &image,
        &plan,
        if case == "linear" { 1 } else { queries.len() },
    )
    .unwrap();
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0u64;
    for _ in 0..iterations {
        let mut outputs = Vec::with_capacity(queries.len());
        let start = Instant::now();
        for query in &queries {
            outputs.push(preview.read(black_box(query.clone())).unwrap());
        }
        elapsed += start.elapsed();
        fingerprint = outputs.iter().flatten().fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        });
        black_box(outputs);
    }
    println!(
        "{{\"ns\":{},\"windows\":{count},\"reads\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        queries.len()
    );
}
