use bald_elf_types::{R_X86_64_CODE_4_GOTPCRELX, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX};
use bald_x86_got_relax::{GotUse, classify_gotpcrel};

const TYPES: [u32; 8] =
    [0, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX, R_X86_64_CODE_4_GOTPCRELX, 44, 45, u32::MAX];

fn compare(bytes: &[u8], offset: u64, addend: i64, executable: bool) {
    for kind in TYPES {
        let expected = if retained_mov16_form(kind, bytes, offset) {
            GotUse::Slot
        } else if added_mov32_form(kind, bytes, offset, addend, executable) {
            GotUse::RelaxMov32ToLea
        } else {
            previous_classifier(kind, bytes, offset, addend, executable)
        };
        assert!(
            classify_gotpcrel(kind, bytes, offset, addend, executable) == expected,
            "kind={kind} bytes={bytes:x?} offset={offset} addend={addend} executable={executable}"
        );
    }
}

// b85e446716 deliberately retains operand-size-prefixed legacy loads:
// their 16-bit immediate encoding cannot hold the relaxed 32-bit address.
fn retained_mov16_form(kind: u32, bytes: &[u8], offset: u64) -> bool {
    if !matches!(kind, R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX) {
        return false;
    }
    let Ok(off) = usize::try_from(offset) else { return false };
    let Some(prefix) = bytes.get(..off) else { return false };
    if prefix.len() < 3 || prefix[prefix.len() - 2] != 0x8b {
        return false;
    }
    let before = &prefix[..prefix.len() - 2];
    before.last() == Some(&0x66)
        || before.len() >= 2 && before[before.len() - 2] == 0x66 && (0x40..=0x4f).contains(before.last().unwrap())
}

// A34-X86_64-01 deliberately adds these 32-bit loads to the frozen oracle.
// GNU 2.44 and LLD 23 turn the REX/REX2 forms into `lea`; GNU also converts
// the legacy GOTPCREL form in code. Decode their width separately so the
// differential test checks both the new decisions and every unchanged one.
fn added_mov32_form(kind: u32, bytes: &[u8], offset: u64, addend: i64, executable: bool) -> bool {
    let Ok(off) = usize::try_from(offset) else { return false };
    if addend != -4 || off < 2 || off > bytes.len() || bytes.len() - off < 4 {
        return false;
    }
    if bytes[off - 2] != 0x8b || bytes[off - 1] & 0xc7 != 5 {
        return false;
    }
    let rex = off.checked_sub(3).map(|at| bytes[at]);
    match kind {
        R_X86_64_GOTPCREL => executable && rex.is_none_or(|byte| !(0x48..=0x4f).contains(&byte)),
        R_X86_64_GOTPCRELX => rex.is_none_or(|byte| !(0x40..=0x4f).contains(&byte)),
        R_X86_64_REX_GOTPCRELX => rex.is_some_and(|byte| (0x40..=0x47).contains(&byte)),
        R_X86_64_CODE_4_GOTPCRELX => off >= 4 && bytes[off - 4] == 0xd5 && bytes[off - 3] & 8 == 0,
        _ => false,
    }
}

#[test]
fn every_rex_payload_and_modrm_preserves_classification() {
    for first in 0..=u8::MAX {
        for last in 0..=u8::MAX {
            for prefix in [&[first, 0x8b, last][..], &[0xd5, first, 0x8b, last], &[first, last]] {
                let mut bytes = prefix.to_vec();
                bytes.extend_from_slice(&[0; 4]);
                for executable in [false, true] {
                    compare(&bytes, prefix.len() as u64, -4, executable);
                }
            }
        }
    }
}

#[test]
fn boundaries_addends_and_trailing_bytes_preserve_classification() {
    for instruction in [
        &[0x48, 0x8b, 5][..],
        &[0x44, 0x8b, 5],
        &[0xd5, 8, 0x8b, 5],
        &[0xd5, 4, 0x8b, 5],
        &[0xff, 0x15],
        &[0xff, 0x25],
        &[0x66, 0x8b, 5],
        &[0x66, 0x44, 0x8b, 5],
        &[0x66, 0x48, 0x8b, 5],
    ] {
        for padding in 0..=5 {
            let mut bytes = vec![0xcc; padding];
            bytes.extend_from_slice(instruction);
            bytes.extend_from_slice(&[0; 7]);
            for length in 0..=bytes.len() {
                for offset in 0..=bytes.len() + 2 {
                    for addend in [-4, -3, 0, i64::MIN, i64::MAX] {
                        for executable in [false, true] {
                            compare(&bytes[..length], offset as u64, addend, executable);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unrepresentable_and_extreme_offsets_cannot_read_an_instruction() {
    for offset in [u64::MAX, u64::MAX - 3, u32::MAX as u64, 1 << 32] {
        for kind in TYPES {
            assert!(classify_gotpcrel(kind, &[0xff, 0x15, 0, 0, 0, 0], offset, -4, true) == GotUse::Slot);
        }
    }
}

// Frozen pre-change algorithm remains the differential oracle outside the
// explicitly added 32-bit forms above, including all invalid boundaries.
fn previous_classifier(rtype: u32, sec: &[u8], r_offset: u64, addend: i64, executable: bool) -> GotUse {
    // Relaxation requires the standard -4 addend (value points at the end of
    // the 4-byte field, i.e. the next instruction).
    if addend != -4 {
        return GotUse::Slot;
    }
    let off = r_offset as usize;
    if off < 2 || off + 4 > sec.len() {
        return GotUse::Slot;
    }
    // REX.W prefix + 8b /r (mov r64, m64) with RIP-relative modrm.
    let rex_mov =
        || off >= 3 && (0x48..=0x4f).contains(&sec[off - 3]) && sec[off - 2] == 0x8b && sec[off - 1] & 0xc7 == 0x05;
    // ff /2 (call m64) with RIP-relative modrm.
    let indirect_call = || sec[off - 2] == 0xff && sec[off - 1] == 0x15;
    match rtype {
        R_X86_64_REX_GOTPCRELX if rex_mov() => GotUse::RelaxMovToLea,
        // APX: REX2 (d5, payload) + 8b /r with RIP-relative modrm, and the
        // payload's W bit set so `lea` keeps the full 64-bit address.
        R_X86_64_CODE_4_GOTPCRELX
            if off >= 4
                && sec[off - 4] == 0xd5
                && sec[off - 3] & 0x08 != 0
                && sec[off - 2] == 0x8b
                && sec[off - 1] & 0xc7 == 0x05 =>
        {
            GotUse::RelaxMovToLea
        }
        R_X86_64_GOTPCRELX if indirect_call() => GotUse::RelaxCallToDirect,
        R_X86_64_GOTPCRELX if sec[off - 2..off] == [0xff, 0x25] => GotUse::RelaxJumpToDirect,
        // Rust's current x86-64 codegen uses legacy GOTPCREL for -fno-plt
        // indirect calls and address loads, even when the final target binds
        // locally. The relocation's opcode is not an assembler promise as it
        // is for GOTPCRELX, so inspect the complete instruction form before
        // applying the same length-preserving rewrites. The caller separately
        // proves the symbol is non-preemptible and has a concrete address.
        R_X86_64_GOTPCREL if executable && indirect_call() => GotUse::RelaxCallToDirect,
        R_X86_64_GOTPCREL if executable && rex_mov() => GotUse::RelaxMovToLea,
        _ => GotUse::Slot,
    }
}

#[test]
fn operand_size_prefixed_legacy_loads_keep_the_got_slot() {
    for rex in std::iter::once(None).chain((0x40..=0x4f).map(Some)) {
        let mut bytes = vec![0x66];
        bytes.extend(rex);
        bytes.extend([0x8b, 0x05, 0, 0, 0, 0]);
        let offset = bytes.len() as u64 - 4;
        for kind in [R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX] {
            for executable in [false, true] {
                assert!(classify_gotpcrel(kind, &bytes, offset, -4, executable) == GotUse::Slot);
            }
        }
    }
}
