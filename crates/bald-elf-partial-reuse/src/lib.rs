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
    let key = reuse.map(|_| {
        let mut key = Key::default();
        key.bytes(b"elf-partial-rela-v1");
        key.bytes(bytemuck::bytes_of(&source));
        key.word(offset);
        key.word(got2 as u64);
        key.optional(target.map(|v| u64::from(v.0)));
        key.optional(target.map(|v| v.1 as u64));
        key.finish()
    });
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
                .checked_add(
                    extra
                        .checked_add(got2)
                        .context("relocation addend overflows i64")?,
                )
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
