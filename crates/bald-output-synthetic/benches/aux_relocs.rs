//! Complete auxiliary relocation writing; fixtures and oracle are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::{Rel32, Rela, Rela32};
use bald_elf_byteorder::{Class, swap_records};
use bald_elf_types::{Arch, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::OutputRelocationSection;
use bald_output_synthetic::write_auxiliary;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn section(offset: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: b".rel.fixture".as_slice().into(),
        flags: 0,
        sh_type: SHT_PROGBITS,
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
fn main() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-rel32-1");
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let arch = match parts[1] {
        "rel32" => Arch::X86,
        "rel32be" => Arch::ArmBe,
        "rela32" => Arch::Riscv32,
        "rela32be" => Arch::Ppc32,
        "rela64be" => Arch::S390x,
        _ => Arch::X86_64,
    };
    let tables: usize = parts[2].parse().unwrap();
    let bad = parts.get(3).copied().unwrap_or("valid");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let size = if arch.is_32bit() {
        if arch.uses_rela() { 12 } else { 8 }
    } else {
        24
    };
    let mut sections = Vec::new();
    let mut relocs = Vec::new();
    for table in 0..tables {
        sections.push(section((13 + table * (count * size + 17)) as u64));
        let mut entries: Vec<_> = (0..count)
            .map(|i| Rela {
                r_offset: (i as u64 * 8) & 0xffff_ffff,
                r_info: ((i as u64 % 0x00ff_ffff) << 32) | (i as u64 % 255),
                r_addend: i as i64 - 65536,
            })
            .collect();
        if count > 0 && bad != "valid" {
            let index = match bad {
                "first" => 0,
                "second" => 1.min(count - 1),
                _ => count - 1,
            };
            entries[index].r_offset = 1u64 << 32;
        }
        relocs.push(OutputRelocationSection {
            section: OutputSectionId::from_usize_unchecked(table),
            target: OutputSectionId::from_u32(0),
            entries,
        });
    }
    let mut out = vec![0xa5; 32 + tables * (count * size + 17)];
    let mut expected = out.clone();
    let reference = (|| -> Result<(), bald_elf_abi::Elf32RangeError> {
        for (table, rel) in relocs.iter().enumerate() {
            let a: Vec<Rela32>;
            let b: Vec<Rel32>;
            let bytes = if arch.is_32bit() && arch.uses_rela() {
                a = rel
                    .entries
                    .iter()
                    .map(Rela32::try_from)
                    .collect::<Result<_, _>>()?;
                bytemuck::cast_slice(&a)
            } else if arch.is_32bit() {
                b = rel
                    .entries
                    .iter()
                    .map(Rel32::try_from)
                    .collect::<Result<_, _>>()?;
                bytemuck::cast_slice(&b)
            } else {
                bytemuck::cast_slice(&rel.entries)
            };
            let start = sections[table].offset.get() as usize;
            expected[start..start + bytes.len()].copy_from_slice(bytes);
            if arch.big_endian() {
                let class = Class::of(arch.is_32bit());
                swap_records(
                    &mut expected[start..start + bytes.len()],
                    if arch.uses_rela() {
                        class.rela
                    } else {
                        class.rel
                    },
                );
            }
        }
        Ok(())
    })()
    .err()
    .map(|e| e.to_string());
    let error = write_auxiliary(&mut out, arch, &sections, &relocs, &[])
        .err()
        .map(|e| e.to_string());
    assert_eq!(error, reference);
    assert_eq!(out, expected);
    if args.iter().any(|s| s == "--capture") {
        use std::io::Write;
        println!("{error:?}");
        std::io::stdout().write_all(&out).unwrap();
        return;
    }
    let mut elapsed = Duration::ZERO;
    for _ in 0..iterations {
        let start = Instant::now();
        let result = write_auxiliary(
            black_box(&mut out),
            black_box(arch),
            black_box(&sections),
            black_box(&relocs),
            &[],
        );
        elapsed += start.elapsed();
        black_box(result).ok();
        black_box(&out);
    }
    assert_eq!(out, expected);
    let fingerprint = out
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{},\"error\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        out.len(),
        error.is_some()
    );
}
