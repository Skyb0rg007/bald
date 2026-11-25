use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::validate_tls_adjacent;

fn section(i: usize, kind: usize, geometry: usize, len: usize) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: format!(".s{i}").into_bytes().into_boxed_slice(),
        flags: if kind == 5 { 0 } else { SHF_ALLOC } | SHF_WRITE | if matches!(kind, 1..=5 | 7) { SHF_TLS } else { 0 },
        sh_type: if matches!(kind, 2..=4) { SHT_NOBITS } else { SHT_PROGBITS },
        size: if matches!(kind, 3 | 4 | 6 | 7) { 0 } else { 16 },
        inputs: if kind == 4 {
            bald_output_section_bits::HostedInputs::NONE
        } else {
            bald_output_section_bits::HostedInputs::ORDINARY
        },
        addr: 0x1000
            + match geometry {
                0 => i * 16,
                1 => i * 128,
                2 => (len - i) * 32,
                _ => ((i * 3) % 7) * 64,
            } as u64,
        align: [0, 1, 3, 64][i % 4],
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn only_placed_sections_can_separate_tls() {
    // kind 0: plain data, 1: TLS data, 4: empty TLS .tbss with no inputs,
    // 5: TLS but not allocated, 6: empty non-TLS.
    let check = |kinds: &[usize]| {
        let sections: Vec<_> = kinds.iter().enumerate().map(|(i, &kind)| section(i, kind, 0, kinds.len())).collect();
        let order: Vec<_> = (0..sections.len()).map(OutputSectionId::from_usize_unchecked).collect();
        validate_tls_adjacent(&sections, &order).map_err(|e| format!("{e:#}"))
    };
    assert_eq!(check(&[]), Ok(()));
    assert_eq!(check(&[0, 1, 1, 0]), Ok(()));
    assert_eq!(check(&[1, 6, 1]), Ok(()));
    assert_eq!(check(&[4, 0, 1]), Ok(()));
    assert_eq!(check(&[1, 0, 5]), Ok(()));
    assert_eq!(check(&[1, 0, 1]), Err("TLS sections are not adjacent: non-TLS section .s1 lies between them".into()));
    assert_eq!(
        check(&[1, 6, 0, 1, 0]),
        Err("TLS sections are not adjacent: non-TLS section .s2 lies between them".into())
    );
}

#[test]
fn logical_intruder_precedes_an_earlier_memory_gap() {
    let mut sections: Vec<_> = (0..5).map(|i| section(i, 1, 1, 5)).collect();
    sections[0].flags &= !SHF_TLS;
    sections[0].addr = 0x1040;
    sections[1].addr = 0x1000;
    sections[2].addr = 0x1080;
    sections[3].flags &= !SHF_TLS;
    let mut order: Vec<_> = (0..5).map(OutputSectionId::from_usize_unchecked).collect();
    let message = validate_tls_adjacent(&sections, &order).unwrap_err().to_string();
    assert_eq!(message, "TLS sections are not adjacent: non-TLS section .s3 lies between them");
    order.pop();
    let message = validate_tls_adjacent(&sections, &order).unwrap_err().to_string();
    assert_eq!(message, "TLS sections are not adjacent: non-TLS section .s0 lies between .s1 and .s2 in memory");
}
