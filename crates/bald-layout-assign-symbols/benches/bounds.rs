//! Complete global preparation; section, resolution and order setup are untimed.
use bald_elf_abi::Sym;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHN_ABS, SHT_NOBITS, SHT_PROGBITS,
};
use bald_input_name::NameHashContext;
use bald_input_types::GlobalId;
use bald_layout_assign_symbols::prep::{GlobalPrep, GlobalPrepRequest, prepare_globals};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::SectionNames;
use bald_layout_types::{IpltSlotId, TlsInfo};
use bald_resolve_types::{Definition, Global, TLS_COMMON};
use std::{hint::black_box, time::Instant};

mod fixtures;

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn capture(p: &GlobalPrep, globals: &[Global<'_>]) -> String {
    let values = [
        p.image_end,
        p.file_backed_end,
        p.bss_start,
        p.exec_end,
        p.gp_anchor,
        p.gp_addr.unwrap_or(u64::MAX),
        u64::from(p.emit_symtab),
        u64::from(p.record_origins),
        u64::from(p.common_shndx.0),
        u64::from(p.common_shndx.1),
        u64::from(p.tls_common_shndx.0),
        u64::from(p.tls_common_shndx.1),
        p.tls_vaddr,
        u64::from(p.other_mask),
        p.ifunc_address(IpltSlotId::from_usize_unchecked(3), 0x1000, 0x2000),
    ];
    let mut text = format!(
        "{values:?}\n{:?}\n{:?}\n",
        p.sec_shndx,
        globals.iter().map(|g| g.value()).collect::<Vec<_>>()
    );
    for shndx in [1, SHN_ABS] {
        let sym = Sym {
            st_name: 0,
            st_info: 6,
            st_other: 0,
            st_shndx: shndx,
            st_value: 0,
            st_size: 0,
        };
        text.push_str(&format!(
            "{:?} {} {:?}\n",
            p.tls_offset(&sym, 1234, "input").map_err(|e| e.to_string()),
            p.local_tls_offset(&sym, 1234, 0),
            p.check_local_tls(|_| "local").map_err(|e| e.to_string())
        ));
    }
    text
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-mixed-symtab");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let (input, mode) = case.rsplit_once('-').unwrap();
    let (count, shape) = input.split_once('-').unwrap();
    let mut sections = Vec::new();
    let mut recorded_order = None;
    if count == "native" {
        let text = match shape {
            "exec" => include_str!("fixtures/native-exec.tsv"),
            "ordered-exec" => include_str!("fixtures/native-ordered-exec.tsv"),
            "pie" => include_str!("fixtures/native-pie.tsv"),
            "ordered-pie" => include_str!("fixtures/native-ordered-pie.tsv"),
            _ => panic!("unknown native capture"),
        };
        recorded_order = Some(
            text.lines()
                .find_map(|s| s.strip_prefix("# order "))
                .unwrap()
                .split_whitespace()
                .map(|s| OutputSectionId::from_usize_unchecked(s.parse().unwrap()))
                .collect(),
        );
        for line in text.lines().filter(|s| !s.starts_with('#')) {
            let f: Vec<_> = line.split_whitespace().collect();
            let name: Vec<_> = if f[0] == "-" {
                Vec::new()
            } else {
                f[0].as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                    .collect()
            };
            sections.push(fixtures::section(
                &name,
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
                f[5].parse().unwrap(),
            ));
        }
    } else if count == "replay" {
        let text = match shape {
            "bash" => include_str!("fixtures/bash.tsv"),
            "clang" => include_str!("fixtures/clang.tsv"),
            "libc" => include_str!("fixtures/libc.tsv"),
            "llvm" => include_str!("fixtures/llvm.tsv"),
            _ => panic!("unknown replay"),
        };
        for line in text.lines().filter(|s| !s.starts_with('#')) {
            let f: Vec<_> = line.split_whitespace().collect();
            sections.push(fixtures::section(
                f[0].as_bytes(),
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
                f[5].parse().unwrap(),
            ));
        }
    } else {
        let count: usize = count.parse().unwrap();
        for i in 0..count {
            let (flags, typ, size) = match shape {
                "code" => (SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 16),
                "data" => (SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 16),
                "bss" => (SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 16),
                "excluded" => (
                    if i % 2 == 0 { 0 } else { SHF_ALLOC },
                    SHT_PROGBITS,
                    if i % 2 == 0 { 16 } else { 0 },
                ),
                "tbss" => (SHF_ALLOC | SHF_TLS | SHF_WRITE, SHT_NOBITS, 16),
                "mixed" | "reverse" | "sparse" | "omitted" | "late" | "two" => match i % 8 {
                    0 | 1 => (SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 16),
                    2 => (0, SHT_PROGBITS, 16),
                    3 => (SHF_ALLOC, SHT_PROGBITS, 0),
                    4 => (SHF_ALLOC | SHF_TLS | SHF_WRITE, SHT_NOBITS, 16),
                    5 => (SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 16),
                    6 => (SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 16),
                    _ => (SHF_ALLOC | SHF_EXECINSTR | SHF_WRITE, SHT_PROGBITS, 16),
                },
                _ => panic!("unknown shape"),
            };
            let name = if i == 5 {
                ".data".to_owned()
            } else if i == 6 {
                ".bss".to_owned()
            } else if i == 4 {
                ".tbss".to_owned()
            } else {
                format!(".s{i}")
            };
            sections.push(fixtures::section(
                name.as_bytes(),
                flags,
                typ,
                size,
                16,
                0x400000 + i as u64 * 128,
            ));
        }
    }
    let mut order: Vec<_> = recorded_order.unwrap_or_else(|| {
        (0..sections.len())
            .map(OutputSectionId::from_usize_unchecked)
            .collect()
    });
    if shape == "reverse" {
        order.reverse();
    }
    if shape == "sparse" {
        order.retain(|id| id.index() % 3 == 0);
    }
    if shape == "two" {
        order.retain(|id| id.index() != 0 && id.index() + 1 != sections.len());
    }
    if shape == "omitted" {
        order.clear();
    }
    if shape == "late" {
        order.pop();
    }
    if mode == "headers" {
        let initial = bald_layout_segments::header_indices(&sections, &order);
        let text = format!("{initial:?}\n");
        if let Some(path) = std::env::var_os("BALD_BOUNDS_CAPTURE") {
            std::fs::write(path, &text).unwrap();
        }
        let fingerprint = text
            .bytes()
            .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
        let start = Instant::now();
        for _ in 0..iterations {
            drop(black_box(bald_layout_segments::header_indices(
                black_box(&sections),
                black_box(&order),
            )));
        }
        let ns = start.elapsed().as_nanos();
        println!(
            "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"sections\":{},\"fingerprint\":{fingerprint}}}",
            sections.len()
        );
        return;
    }
    let mut by_name: SectionNames = sections
        .iter()
        .enumerate()
        .map(|(i, s)| (s.name.clone(), OutputSectionId::from_usize_unchecked(i)))
        .collect();
    let bss = sections
        .iter()
        .position(|s| s.is_nobits() && s.flags & SHF_TLS == 0)
        .map(OutputSectionId::from_usize_unchecked);
    let tbss = sections
        .iter()
        .position(|s| s.is_nobits() && s.flags & SHF_TLS != 0)
        .map(OutputSectionId::from_usize_unchecked);
    if mode == "common" {
        for id in [bss, tbss].into_iter().flatten() {
            sections[id.index()].size = 128;
        }
        if let Some(id) = bss {
            by_name.insert(b".bss".as_slice().into(), id);
        }
    }
    let keys = NameHashContext::default();
    keys.install(&[0; bald_input_name::NH_KEY_WORDS]);
    let make_globals = || {
        if mode == "common" {
            (0..8)
                .map(|i| {
                    let mut g = Global::undefined(b"common");
                    g.def = Definition::Common { size: 8, align: 8 };
                    g.tls = if i % 2 == 0 { 0 } else { TLS_COMMON };
                    g
                })
                .collect()
        } else {
            Vec::new()
        }
    };
    let offsets: Vec<_> = (0..if mode == "common" { 8 } else { 0 })
        .map(|i| (GlobalId::from_usize_unchecked(i), i as u64 * 8))
        .collect();
    let make_resolution = || fixtures::resolution(keys.keys(), make_globals());
    let arch = match mode {
        "riscv" => Arch::Riscv64,
        "ppc32" => Arch::Ppc32,
        "ppc64" => Arch::Ppc64,
        "elfv1" => Arch::Ppc64V1,
        "arm" => Arch::Aarch64,
        _ => Arch::X86_64,
    };
    let tls = (mode == "tls").then_some(TlsInfo {
        vaddr: 0x8000,
        paddr: 0x8000,
        offset: 0,
        filesz: 16,
        memsz: 32,
        align: 16,
    });
    let prepare = |resolution: &mut _| {
        prepare_globals(GlobalPrepRequest {
            bss_placed: false,
            script: None,
            crossrefs: false,
            vaddr: 0x900000,
            base: 0x400000,
            outsecs: &sections,
            by_name: &by_name,
            arch,
            relax_gp: false,
            shared: false,
            strip_all: mode == "stripped",
            emit_relocs: true,
            resolution,
            dyn_info: &mut None,
            common_sec: bss.filter(|_| mode == "common"),
            tls_common_sec: tbss.filter(|_| mode == "common"),
            common_sec_base: bss.map(|id| (id, 3)),
            common_offsets: &offsets,
            order: &order,
            tls,
            script_gp: (mode == "riscv").then_some(0x1234),
            incremental_recording: true,
            pac_iplt: false,
            lld: mode == "lld" || mode == "tls",
            relro_range: (0, 0),
            empty_data_cursor: Default::default(),
            empty_data_skew: false,
            empty_data_alignment: 4096,
            ldata_segment: None,
        })
    };
    let mut resolution = make_resolution();
    let initial = prepare(&mut resolution);
    let text = capture(&initial, &resolution.globals);
    if let Some(path) = std::env::var_os("BALD_BOUNDS_CAPTURE") {
        std::fs::write(path, &text).unwrap();
    }
    let fingerprint = text
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    // Ordinary requests do not mutate resolution. Commons get a fresh input per call.
    let mut work: Vec<_> = if mode == "common" {
        (0..iterations).map(|_| make_resolution()).collect()
    } else {
        Vec::new()
    };
    let start = Instant::now();
    if mode == "common" {
        for r in &mut work {
            drop(black_box(prepare(black_box(r))));
        }
    } else {
        for _ in 0..iterations {
            drop(black_box(prepare(black_box(&mut resolution))));
        }
    }
    let ns = start.elapsed().as_nanos();
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"sections\":{},\"fingerprint\":{fingerprint}}}",
        sections.len()
    );
}
