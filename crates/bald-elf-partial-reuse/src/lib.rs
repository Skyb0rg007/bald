//! Rewritten ELF partial relocation records, keyed by current symbol mapping.
use anyhow::{Context, Result};
use bald_elf_abi::Rela;
use bald_relink_reuse::{Key, Session};
pub fn rewrite(
    source: Rela,
    offset: u64,
    target: Option<(u32, i64)>,
    got2: i64,
    reuse: Option<&Session>,
) -> Result<Rela> {
    // Preserve checked-addition failures before consulting retained successes.
    let target = adjustment(target, got2)?;
    let key = reuse.map(|_| dependencies(source, offset, target));
    if let Some((reuse, key)) = reuse.zip(key)
        && let Some(bytes) = reuse.probe(key)
        && bytes.len() == 24
    {
        let result = bytemuck::pod_read_unaligned(&bytes);
        reuse.accept(key, bytes, true);
        return Ok(result);
    }
    let result = match target {
        Some((symbol, extra)) => Rela {
            r_offset: offset,
            r_info: ((symbol as u64) << 32) | u64::from(source.rtype()),
            r_addend: source
                .r_addend
                .checked_add(extra)
                .context("relocation addend overflows i64")?,
        },
        None => Rela {
            r_offset: offset,
            r_info: 0,
            r_addend: 0,
        },
    };
    if let Some((reuse, key)) = reuse.zip(key) {
        reuse.record(key, bytemuck::bytes_of(&result));
    }
    Ok(result)
}

fn adjustment(target: Option<(u32, i64)>, got2: i64) -> Result<Option<(u32, i64)>> {
    target
        .map(|(symbol, extra)| {
            extra
                .checked_add(got2)
                .map(|extra| (symbol, extra))
                .context("relocation addend overflows i64")
        })
        .transpose()
}
fn dependencies(source: Rela, offset: u64, target: Option<(u32, i64)>) -> [u8; 16] {
    let mut key = Key::with_capacity(80);
    key.bytes(b"elf-partial-rela-v2");
    key.word(offset);
    key.optional(target.map(|v| u64::from(v.0)));
    if let Some((_, extra)) = target {
        // Input symbol indices and offsets have already been remapped. A
        // discarded target writes a null record and consumes neither field.
        key.word(u64::from(source.rtype()));
        key.word(source.r_addend as u64);
        key.word(extra as u64);
    }
    key.finish()
}
#[cfg(test)]
#[path = "../tests/unit/proofs.rs"]
mod tests;
