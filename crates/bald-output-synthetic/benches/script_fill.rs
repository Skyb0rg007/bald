//! Complete auxiliary writer; inputs, allocation, oracle and checksum are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::{Rel32, Rela, Rela32};
use bald_elf_byteorder::{Class, swap_records};
use bald_elf_types::{Arch, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::ScriptWrite;
use bald_layout_types::OutputRelocationSection;
use bald_output_synthetic::write_auxiliary;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn section(offset: u64, nobits: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: b".fixture".as_slice().into(),
        flags: 0,
        sh_type: if nobits { SHT_NOBITS } else { SHT_PROGBITS },
        align: 1,
        size: 0,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

fn reference(
    out: &mut [u8],
    arch: Arch,
    sections: &[OutputSection],
    relocs: &[OutputRelocationSection],
    writes: &[ScriptWrite],
) {
    for rel in relocs {
        let start = sections[rel.section.index()].offset.get() as usize;
        let narrow: Vec<Rel32>;
        let narrow_a: Vec<Rela32>;
        let class = Class::of(arch.is_32bit());
        let bytes = if arch.is_32bit() && arch.uses_rela() {
            narrow_a = rel
                .entries
                .iter()
                .map(Rela32::try_from)
                .collect::<Result<_, _>>()
                .unwrap();
            bytemuck::cast_slice(&narrow_a)
        } else if arch.is_32bit() {
            narrow = rel
                .entries
                .iter()
                .map(Rel32::try_from)
                .collect::<Result<_, _>>()
                .unwrap();
            bytemuck::cast_slice(&narrow)
        } else {
            bytemuck::cast_slice(&rel.entries)
        };
        out[start..start + bytes.len()].copy_from_slice(bytes);
        if arch.big_endian() {
            swap_records(
                &mut out[start..start + bytes.len()],
                if arch.uses_rela() {
                    class.rela
                } else {
                    class.rel
                },
            );
        }
    }
    for write in writes {
        let sec = &sections[write.out_sec.index()];
        if sec.is_nobits() || write.pattern.is_empty() {
            continue;
        }
        let start = (sec.offset + write.offset).get() as usize;
        let end = start + write.len as usize;
        if end > out.len() {
            continue;
        }
        for i in 0..write.len as usize {
            out[start + i] = write.pattern[i % write.pattern.len()];
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|v| v != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-4-fill");
    let parts: Vec<_> = case.split('-').collect();
    let length: usize = parts[0].parse().unwrap();
    let width: usize = parts[1].parse().unwrap();
    let shape = parts[2];
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let arch = match shape {
        "rel32" => Arch::X86,
        "rela32be" => Arch::Ppc32,
        "rela64be" => Arch::Ppc64Be,
        _ => Arch::X86_64,
    };
    let sites = match shape {
        "many" | "scalar" => 256,
        "overlap" => 16,
        "none" => 0,
        _ => 1,
    };
    let mut sections = vec![section(13, shape == "nobits"), section(0, false)];
    let mut writes = Vec::new();
    for i in 0..sites {
        let size = if shape == "scalar" {
            1 << (i % 4)
        } else {
            length
        };
        let pattern_len = if shape == "scalar" { size } else { width };
        writes.push(ScriptWrite {
            out_sec: OutputSectionId::from_u32(0),
            offset: if shape == "overlap" {
                i as u64
            } else {
                (i * (length + 3)) as u64
            },
            len: size as u64,
            pattern: (0..pattern_len)
                .map(|j| (j as u8).wrapping_mul(37).wrapping_add(i as u8))
                .collect(),
        });
    }
    let mut output = vec![0xa5; (sites * (length + 3) + 32).max(2048)];
    if shape == "outside" {
        sections[0].offset = FileOffset::new(output.len() as u64);
    }
    let relocs = if shape.starts_with("rel") {
        vec![OutputRelocationSection {
            section: OutputSectionId::from_u32(1),
            target: OutputSectionId::from_u32(0),
            entries: (0..32)
                .map(|i| Rela {
                    r_offset: i * 8,
                    r_info: ((i % 7) << 32) | 1,
                    r_addend: i as i64 - 5,
                })
                .collect(),
        }]
    } else {
        Vec::new()
    };
    let mut expected = output.clone();
    reference(&mut expected, arch, &sections, &relocs, &writes);
    write_auxiliary(&mut output, arch, &sections, &relocs, &writes).unwrap();
    assert_eq!(output, expected);
    if args.iter().any(|a| a == "--capture") {
        use std::io::Write;
        std::io::stdout().write_all(&output).unwrap();
        return;
    }
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let start = Instant::now();
        write_auxiliary(
            black_box(&mut output),
            black_box(arch),
            black_box(&sections),
            black_box(&relocs),
            black_box(&writes),
        )
        .unwrap();
        elapsed += start.elapsed();
        black_box(&output);
    }
    assert_eq!(output, expected);
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{},\"sites\":{sites},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        output.len()
    );
}
