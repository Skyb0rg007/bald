use bald_address_domains::{FileOffset, Lma};
use bald_elf_arm::branch::ThunkStyle;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_records::Veneer;
use bald_layout_script_types::ScriptWrite;
use bald_output_synthetic::{NoteLayout, VeneerLayout, write, write_auxiliary_remapped};

fn section(address: u64, offset: u64, size: u64, pure: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: b".text".as_slice().into(),
        flags: SHF_ALLOC | SHF_EXECINSTR | if pure { 0x2000_0000 } else { 0 },
        sh_type: SHT_PROGBITS,
        align: 4,
        size,
        entsize: 0,
        addr: address,
        lma: Lma::at_vma(address),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
fn view<'a>(sections: &'a [OutputSection], veneers: &'a [Veneer], arch: Arch, pic: bool) -> VeneerLayout<'a> {
    VeneerLayout {
        pic,
        aarch64_absolute: false,
        ppc64_toc: 0,
        ppc64_save_restore: None,
        ppc64_power10_stubs: false,
        outsecs: sections,
        veneers,
        arch,
        patches: &[],
        arm_thunks: ThunkStyle::Interworking,
    }
}
fn emit(bytes: &mut [u8], sections: &[OutputSection], stubs: VeneerLayout<'_>) {
    write(
        bytes,
        &[],
        sections,
        None,
        stubs,
        NoteLayout {
            lld: true,
            outsecs: sections,
            gnu_property: None,
            riscv_attributes: None,
            package: None,
            memtag: None,
            build_id: None,
            arch: stubs.arch,
        },
        &[],
    )
    .unwrap();
}
#[test]
fn instruction_only_far_stubs_have_exact_extents_and_survive_script_fill() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be] {
        for pic in [false, true] {
            for pure in [false, true] {
                for address in [0x10000u64, 0x10004] {
                    for target in [address + 0x1000, address + (1 << 33), address.wrapping_sub(1 << 33)] {
                        let far = target.abs_diff(address) > (1 << 32);
                        let expected = if !far {
                            16
                        } else if pure {
                            if pic { 28 } else { 20 }
                        } else {
                            24 + (address & 4)
                        };
                        let sections = [section(address, 0, 96, pure)];
                        let veneers = [Veneer::new(address, target)];
                        let stubs = view(&sections, &veneers, arch, pic);
                        assert_eq!(stubs.veneer_len(&veneers[0]), expected);
                        for fill in [0xa5, 0x5a] {
                            let mut bytes = vec![fill; 96];
                            emit(&mut bytes, &sections, stubs);
                            assert_eq!(
                                bytes.iter().rposition(|&b| b != fill).map(|at| at + 1),
                                Some(expected as usize)
                            );
                            if pure && far {
                                for word in bytes[..expected as usize].as_chunks::<4>().0 {
                                    let instruction = u32::from_le_bytes(*word);
                                    assert_ne!(instruction & 0x3b00_0000, 0x1800_0000, "no literal loads in XO code");
                                }
                            }
                            let before = bytes.clone();
                            let writes = [ScriptWrite {
                                out_sec: OutputSectionId::from_usize_unchecked(0),
                                offset: 0,
                                len: 96,
                                pattern: vec![0xcc],
                            }];
                            write_auxiliary_remapped(&mut bytes, arch, &sections, &[], &writes, None, Some(stubs))
                                .unwrap();
                            assert_eq!(&bytes[..expected as usize], &before[..expected as usize]);
                            assert!(bytes[expected as usize..].iter().all(|&b| b == 0xcc));
                        }
                    }
                }
            }
        }
    }
}

/// Real user-mode execution of the public emitter's code, not an opcode
/// interpreter. ET_DYN adds a runtime load bias; both call directions exceed 4GiB.
#[cfg(target_os = "linux")]
#[test]
fn execute_only_far_calls_run_with_and_without_a_load_bias() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    if !Command::new("qemu-aarch64").arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: needs qemu-aarch64");
        return;
    }
    let directory = std::env::temp_dir().join(format!(
        "bald-xo-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    for pic in [false, true] {
        for reverse in [false, true] {
            let (near, far) = if reverse { (0x200000000u64, 0x10000u64) } else { (0x10000, 0x200000000) };
            let sections = [section(near, 0x1000, 64, true), section(far, 0x2000, 8, true)];
            let veneers = [Veneer::new(near + 12, far)];
            let mut bytes = vec![0; 0x2008];
            for (i, word) in [0x9400_0003u32, 0xd280_0ba8, 0xd400_0001].iter().enumerate() {
                bytes[0x1000 + i * 4..0x1004 + i * 4].copy_from_slice(&word.to_le_bytes());
            }
            for (i, word) in [0xd280_0540u32, 0xd65f_03c0].iter().enumerate() {
                bytes[0x2000 + i * 4..0x2004 + i * 4].copy_from_slice(&word.to_le_bytes());
            }
            emit(&mut bytes, &sections, view(&sections, &veneers, Arch::Aarch64, pic));
            bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            bytes[16..18].copy_from_slice(&(if pic { 3u16 } else { 2 }).to_le_bytes());
            bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
            bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
            bytes[24..32].copy_from_slice(&near.to_le_bytes());
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
            let mut loads = [(near, 0x1000u64, 64u64), (far, 0x2000, 8)];
            loads.sort_by_key(|load| load.0);
            for (i, (address, offset, size)) in loads.into_iter().enumerate() {
                let at = 64 + i * 56;
                bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
                bytes[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes()); // PF_X only, no readable data pool.
                for (field, value) in [(8, offset), (16, address), (24, address), (32, size), (40, size), (48, 0x1000)]
                {
                    bytes[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
                }
            }
            let image = directory.join(format!("{pic}-{reverse}.elf"));
            std::fs::write(&image, bytes).unwrap();
            std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o700)).unwrap();
            let ran = Command::new("qemu-aarch64").args(["-cpu", "max"]).arg(&image).output().unwrap();
            assert_eq!(
                ran.status.code(),
                Some(42),
                "pic={pic}/reverse={reverse}: {}",
                String::from_utf8_lossy(&ran.stderr)
            );
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn absolute_lld_thunks_have_exact_literal_or_instruction_only_extents() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be] {
        for address in [0x10000u64, 0x10004] {
            for target in [address + 0x1000, address + (1 << 33)] {
                for pure in [false, true] {
                    let sections = [section(address, 16, 64, pure)];
                    let veneers = [Veneer { address, target, section: 0 }];
                    let mut layout = view(&sections, &veneers, arch, false);
                    layout.aarch64_absolute = true;
                    let size = if pure { 20 } else { 16 };
                    assert_eq!(layout.veneer_len(&veneers[0]), size);
                    let mut bytes = [0xcc; 96];
                    emit(&mut bytes, &sections, layout);
                    if pure {
                        let words = bald_aarch64_encoding::thunk::xo_words(address, target, false);
                        for (i, word) in words[..5].iter().enumerate() {
                            assert_eq!(&bytes[16 + i * 4..20 + i * 4], &word.to_le_bytes());
                        }
                    } else {
                        assert_eq!(&bytes[16..20], &0x5800_0050u32.to_le_bytes());
                        assert_eq!(&bytes[20..24], &0xd61f_0200u32.to_le_bytes());
                        assert_eq!(
                            &bytes[24..32],
                            &if arch.big_endian() { target.to_be_bytes() } else { target.to_le_bytes() }
                        );
                    }
                    assert!(bytes[..16].iter().all(|&byte| byte == 0xcc));
                    assert!(bytes[16 + size as usize..].iter().all(|&byte| byte == 0xcc));
                }
            }
        }
    }
}

#[test]
fn non_pic_lld_literals_keep_absolute_targets_and_exact_extents() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be] {
        for address in [0x10000u64, 0x10004] {
            for target in [address + (1 << 28), address + (1 << 33)] {
                let sections = [section(address, 0, 32, false)];
                let veneers = [Veneer::new(address, target)];
                let mut layout = view(&sections, &veneers, arch, false);
                layout.aarch64_absolute = true;
                assert_eq!(layout.veneer_len(&veneers[0]), 16);
                let mut bytes = vec![0xa5; 32];
                emit(&mut bytes, &sections, layout);
                assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 0x5800_0050);
                assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 0xd61f_0200);
                let expected = if arch.big_endian() { target.to_be_bytes() } else { target.to_le_bytes() };
                assert_eq!(bytes[8..16], expected);
                assert!(bytes[16..].iter().all(|&byte| byte == 0xa5));
            }
        }
    }
}
