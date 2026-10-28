//! Time complete section-order assignment; section setup and validation are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use std::{cell::Cell, hint::black_box, time::Instant};

use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_control::{OrderToken, SectionGroup, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_user_placement::order::{OrderInputs, OrderedLayout, assign, sort};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn section(name: &[u8], flags: u64, sh_type: u32, size: u64, align: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type,
        size,
        align,
        script_command: None,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

fn fingerprint(layout: &OrderedLayout, sections: &[OutputSection]) -> u64 {
    let mut h = 0u64;
    let mut add = |n| {
        h = h.wrapping_mul(31).wrapping_add(n);
    };
    for n in [
        layout.headers_addr.unwrap_or(u64::MAX),
        layout.phnum,
        layout.unused_phdrs,
        layout.vaddr,
        layout.off,
        layout.relro.map_or(u64::MAX, |r| r.0),
        layout.relro.map_or(u64::MAX, |r| r.1),
    ] {
        add(n);
    }
    for s in &layout.segments {
        for n in [
            u64::from(s.flags),
            s.first as u64,
            s.last as u64,
            s.vaddr,
            s.paddr,
            s.offset,
            s.filesz,
            s.memsz,
            s.align,
        ] {
            add(n);
        }
    }
    let mut symbols: Vec<_> = layout.symbols.iter().collect();
    symbols.sort_unstable();
    for (name, value) in symbols {
        for b in name {
            add(u64::from(*b));
        }
        add(*value);
    }
    for s in sections {
        for n in [s.addr, s.lma.get(), s.offset.get()] {
            add(n);
        }
    }
    h
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let mut sections = Vec::new();
    let shape = if let Some(("replay", name)) = case.split_once('-') {
        let text = match name {
            "bash" => include_str!("fixtures/bash.tsv"),
            "clang" => include_str!("fixtures/clang.tsv"),
            _ => panic!("unknown replay"),
        };
        for line in text.lines().filter(|s| !s.starts_with('#')) {
            let f: Vec<_> = line.split_whitespace().collect();
            sections.push(section(
                f[0].as_bytes(),
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
            ));
        }
        "mixed"
    } else {
        let (count, shape) = case.split_once('-').unwrap();
        for i in 0..count.parse().unwrap() {
            let (flags, typ) = match shape {
                "unallocated" => (0, SHT_PROGBITS),
                "flat" => (SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS),
                "split" => (
                    SHF_ALLOC | SHF_EXECINSTR | if i % 2 == 0 { 0 } else { SHF_WRITE },
                    SHT_PROGBITS,
                ),
                "tbss" => (SHF_ALLOC | SHF_WRITE | SHF_TLS, SHT_NOBITS),
                "mixed" | "off" | "execute" | "named" | "partial" | "repeat" => match i % 7 {
                    0 => (SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS),
                    1 => (SHF_ALLOC, SHT_PROGBITS),
                    2 => (SHF_ALLOC | SHF_WRITE, SHT_PROGBITS),
                    3 => (SHF_ALLOC | SHF_WRITE | SHF_TLS, SHT_PROGBITS),
                    4 | 6 => (SHF_ALLOC | SHF_WRITE | SHF_TLS, SHT_NOBITS),
                    _ => (SHF_ALLOC | SHF_WRITE, SHT_NOBITS),
                },
                _ => panic!("unknown shape"),
            };
            sections.push(section(
                format!(".section{i}").as_bytes(),
                flags,
                typ,
                if i % 13 == 12 {
                    0
                } else {
                    17 + (i % 97) as u64
                },
                1 << (i % 7),
            ));
        }
        shape
    };
    let mut tokens = Vec::new();
    if !matches!(shape, "flat" | "tbss" | "unallocated") {
        tokens.extend([
            OrderToken::Section("EHDR".into()),
            OrderToken::Section("PHDR".into()),
        ]);
    }
    for group in [
        SectionGroup::Text,
        SectionGroup::Rodata,
        SectionGroup::Data,
        SectionGroup::Bss,
    ] {
        tokens.extend([
            OrderToken::Group(group),
            OrderToken::Align(16),
            OrderToken::Symbol(format!("end_{group:?}")),
        ]);
    }
    if shape == "named" {
        tokens.extend(
            sections
                .iter()
                .map(|s| OrderToken::Section(String::from_utf8(s.name.to_vec()).unwrap())),
        );
    }
    let mut order: Vec<_> = (0..sections.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    if shape == "partial" {
        order.retain(|id| id.index() % 2 == 0);
    } else if shape == "repeat" {
        order.reverse();
        order.extend_from_within(..order.len().div_ceil(2));
    }
    sort(&tokens, &sections, &mut order).unwrap();
    let calls = Cell::new(0);
    let headers = |n| {
        calls.set(calls.get() + 1);
        64 + n * 56
    };
    let inputs = OrderInputs {
        tokens: &tokens,
        order: &order,
        base: 0x400000,
        page: 4096,
        separate: if shape == "off" {
            SeparateCode::Off
        } else {
            SeparateCode::Loadable
        },
        rosegment: true,
        execute_only: shape == "execute",
        extra_phdrs: 2,
        headers_size: &headers,
        relro: &|s| s.flags & SHF_WRITE != 0 && s.sh_type != SHT_NOBITS,
        dynamic: !matches!(shape, "flat" | "tbss" | "unallocated"),
    };
    let mut initial = sections.clone();
    let output = assign(&inputs, &mut initial).unwrap();
    let passes = calls.get();
    let fingerprint = fingerprint(&output, &initial);
    if let Some(path) = std::env::var_os("BALD_SECTION_CAPTURE") {
        let mut capture = String::new();
        for s in &output.segments {
            capture.push_str(&format!(
                "LOAD {} {} {} {} {} {} {} {} {}\n",
                s.flags, s.first, s.last, s.vaddr, s.paddr, s.offset, s.filesz, s.memsz, s.align
            ));
        }
        for s in &initial {
            capture.push_str(&format!("{:?} {} {} {}\n", s.name, s.addr, s.lma, s.offset));
        }
        let mut symbols: Vec<_> = output.symbols.iter().collect();
        symbols.sort_unstable();
        capture.push_str(&format!(
            "{} {:?} {} {} {} {} {:?} {:?}\n",
            passes,
            output.headers_addr,
            output.phnum,
            output.unused_phdrs,
            output.vaddr,
            output.off,
            output.relro,
            symbols
        ));
        std::fs::write(path, capture).unwrap();
    }
    let mut work: Vec<_> = (0..iterations).map(|_| sections.clone()).collect();
    let start = Instant::now();
    for s in &mut work {
        drop(black_box(assign(black_box(&inputs), black_box(s)).unwrap()));
    }
    let elapsed = start.elapsed().as_nanos();
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{elapsed},\"sections\":{},\"segments\":{},\"passes\":{passes},\"fingerprint\":{fingerprint}}}",
        sections.len(),
        output.segments.len()
    );
}
