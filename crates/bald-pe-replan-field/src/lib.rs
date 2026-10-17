//! Memoize PE relocation arithmetic and its loader relocation records.
mod dependencies;
use anyhow::Result;
use bald_pe_write_reloc::{RelocInput, apply_reloc};
use bald_relink_reuse::{Key, Session};

pub fn apply(
    file: &mut [u8],
    input: RelocInput,
    records: &mut Vec<(u64, u16)>,
    reuse: Option<&Session>,
) -> Result<()> {
    let Some(reuse) = reuse else {
        return apply_reloc(file, input, records);
    };
    let Some(source) = file.get(input.field..) else {
        return apply_reloc(file, input, records);
    };
    // Replay exactly the field consumed by the applier. Each sequential
    // relocation proves the current bytes, including preceding overlap writes.
    let Some(len) = field_width(input.machine, input.rtype) else {
        return apply_reloc(file, input, records);
    };
    if source.len() < len {
        return apply_reloc(file, input, records);
    }
    let mut key = Key::default();
    // Keep the established identity for unchanged forms. Besides retaining
    // compatible records, this avoids perturbing lookup order for hot RVA
    // fields when other relocation proofs change.
    key.bytes(match (input.machine, input.rtype) {
        // The common AMD64 address/RVA forms keep their direct identity path.
        (0x8664, 0..=3) => {
            if input.rtype == 3 && input.target_absolute {
                b"pe-field-v6"
            } else {
                b"pe-field-v3"
            }
        }
        (0xaa64, 4 | 6 | 7 | 9..=11) => b"pe-field-v4",
        _ if dependencies::relative(input) => b"pe-field-v5",
        _ if dependencies::absolute_u32(input).is_some() => b"pe-field-v6",
        _ => b"pe-field-v3",
    });
    key.bytes(&source[..len]);
    dependencies::append(&mut key, input, &source[..len]);
    let key = key.finish();
    if let Some(saved) = reuse.probe(key) {
        let payload = saved.get(len..);
        if saved.len() >= len && payload.is_some_and(|v| v.len() % 10 == 0) {
            let payload = payload.unwrap();
            file[input.field..][..len].copy_from_slice(&saved[..len]);
            for row in payload.as_chunks::<10>().0 {
                records.push((
                    u64::from_le_bytes(row[..8].try_into().unwrap()),
                    u16::from_le_bytes(row[8..].try_into().unwrap()),
                ));
            }
            reuse.accept(key, saved, true);
            return Ok(());
        }
    }
    let start = records.len();
    apply_reloc(file, input, records)?;
    let mut saved = file[input.field..][..len].to_vec();
    for &(rva, kind) in &records[start..] {
        saved.extend_from_slice(&rva.to_le_bytes());
        saved.extend_from_slice(&kind.to_le_bytes());
    }
    reuse.record(key, &saved);
    Ok(())
}

// Widths of the forms supported by bald-pe-write-reloc. Unknown forms keep
// using its diagnostic path and cannot accidentally retain a partial write.
fn field_width(machine: u16, kind: u16) -> Option<usize> {
    match (machine, kind) {
        (_, 0) => Some(0),
        (0x8664, 1) | (0xaa64, 14) => Some(8),
        (0x8664 | 0x14c, 10) | (0xaa64, 13) => Some(2),
        (0x8664, 2..=9 | 11) | (0xaa64, 1..=12 | 15..=17) | (0x14c, 6 | 7 | 11 | 20) => Some(4),
        _ => None,
    }
}

#[cfg(test)]
#[path = "../tests/unit/dependencies.rs"]
mod tests;
