//! Full public Mach-O layout, including input ownership copies and result drop.
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_macho_core::{Arch, HeaderOptions, OutSec, OutputMode};
use bald_macho_layout::{ImageLayout, LayoutOptions, LayoutRequest, layout_reusing};
use bald_macho_types::{
    S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
};
use bald_relink_reuse::Session;
use std::{hint::black_box, path::Path, sync::Arc, time::Instant};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "macho-sort-bench",
    )
    .unwrap()
}
fn snapshot(result: &Result<(ImageLayout, Vec<OutSec>), String>) -> Vec<u8> {
    let value = match result {
        Err(error) => serde_json::json!({"error":error}),
        Ok((p, sections)) => serde_json::json!({
            "sections": sections.iter().map(|s|serde_json::json!([
                s.segname,s.sectname,s.flags,s.align_pow2,s.size,s.addr,s.offset,
                s.zerofill,s.reserved1,s.reserved2,s.parts.len()])).collect::<Vec<_>>(),
            "text":p.text_out.iter().map(|id|id.index()).collect::<Vec<_>>(),
            "data":p.data_out.iter().map(|id|id.index()).collect::<Vec<_>>(),
            "state":[p.install_name,p.sizeofcmds,p.arm64e,p.chained,p.text_vmsize,p.text_filesize,
                p.data_vmaddr,p.data_vmsize,p.data_fileoff,p.linkedit_fileoff],
            "segments":p.data_segs.iter().map(|s|serde_json::json!([
                s.name,s.vmaddr,s.vmsize,s.fileoff,s.filesize,s.maxprot,s.initprot,s.flags,
                s.members.iter().map(|id|id.index()).collect::<Vec<_>>()])).collect::<Vec<_>>()
        }),
    };
    serde_json::to_vec(&value).unwrap()
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let sections: Vec<_> = (0..count)
        .map(|i| {
            let segment = if i % 4 == 0 { "__TEXT" } else { "__DATA" };
            let name = match parts[1] {
                "ties" => "__duplicate".to_owned(),
                "objc" => ["__data", "__objc_selrefs", "__datb"][i % 3].to_owned(),
                _ => format!("__s{i:013}"),
            };
            let tls = i % 4 != 0 && i % 11 == 0;
            let zerofill = i % 4 != 0 && i % 7 == 0;
            OutSec {
                segname: segment.into(),
                sectname: name,
                flags: if i % 4 == 0 {
                    S_ATTR_PURE_INSTRUCTIONS
                } else if tls {
                    if zerofill {
                        S_THREAD_LOCAL_ZEROFILL
                    } else {
                        S_THREAD_LOCAL_REGULAR
                    }
                } else if zerofill {
                    S_ZEROFILL
                } else {
                    0
                },
                align_pow2: (i % 4) as u32,
                size: 1 + (i % 63) as u64,
                addr: 0,
                offset: 0,
                zerofill,
                reserved1: i as u32,
                reserved2: (i % 13) as u32,
                parts: Vec::new(),
            }
        })
        .collect();
    let mut sections = sections;
    // Start with the actual public layout order, then vary input discovery order.
    let header = HeaderOptions {
        incremental: parts[2] == "incr",
        ..HeaderOptions::default()
    };
    let layout = |mut current: Vec<OutSec>, reuse: Option<&Session>| {
        let result = layout_reusing(
            LayoutRequest {
                output: Path::new("out"),
                options: LayoutOptions {
                    sectalign: &[],
                    install_name: None,
                    chained_fixups: false,
                    init_routine: false,
                    rpaths: &[],
                    headerpad: None,
                    headerpad_max: false,
                    segprot: &[],
                    header: &header,
                    segments: &[],
                    bounded: &[],
                    platform_version: (1, 0x000b_0000, 0),
                },
                objects: &[],
                dylibs: &[],
                out_secs: &mut current,
                arch: Arch::Arm64,
                page: 0x4000,
                mode: OutputMode::StaticExecutable,
            },
            black_box(reuse),
        );
        result
            .map(|plan| (plan, current))
            .map_err(|e| e.to_string())
    };
    let order = layout(sections.clone(), None).unwrap().0;
    let ids: Vec<_> = order.text_out.into_iter().chain(order.data_out).collect();
    sections = ids
        .into_iter()
        .map(|id| sections[id.index()].clone())
        .collect();
    match parts[1] {
        "reverse" => sections.reverse(),
        "shuffle" => {
            let mut random = 0x9412_7384u64;
            for i in (1..sections.len()).rev() {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                sections.swap(i, random as usize % (i + 1));
            }
        }
        _ => {}
    }
    let expected = snapshot(&layout(sections.clone(), None));
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cold = session(&path);
    if parts[3] == "hit" {
        assert_eq!(snapshot(&layout(sections.clone(), Some(&cold))), expected);
        cold.save();
    }
    let warm = session(&path);
    assert_eq!(warm.warm, parts[3] == "hit");
    let reuse = match parts[3] {
        "none" => None,
        "miss" => Some(cold.as_ref()),
        _ => Some(warm.as_ref()),
    };
    let operation = || layout(black_box(sections.clone()), reuse);
    assert_eq!(snapshot(&operation()), expected);
    let begin = Instant::now();
    for _ in 0..iterations {
        let _ = black_box(operation());
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(snapshot(&operation()), expected);
    let hash = expected
        .iter()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(*b)));
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{hash},\"length\":{}}}",
        expected.len()
    );
}
