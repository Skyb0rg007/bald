//! Moving a field must not leave the loader writing its old address.
use anyhow::{Context as _, Result, ensure};
use bald_aarch64_pauth::SHT_AARCH64_AUTH_RELR;
use bald_elf_types::{
    DF_TEXTREL, DT_FLAGS, DT_TEXTREL, ELFCLASS64, ELFDATA2MSB, SHF_ALLOC, SHF_WRITE, SHT_DYNAMIC,
    SHT_NOBITS, SHT_REL, SHT_RELA, SHT_RELR,
};
use bald_input_cache_patch::{PatchMode, PatchPlan};

pub(super) fn check(map: &[u8], plan: &PatchPlan) -> Result<()> {
    let moved: Vec<_> = plan
        .files
        .iter()
        .flat_map(|file| &file.secs)
        .flat_map(|section| {
            let transplants = match &section.mode {
                PatchMode::Resize { transplants, .. } => transplants.as_slice(),
                PatchMode::Window { .. }
                | PatchMode::Gaps { .. }
                | PatchMode::FieldWrites { .. } => &[],
            };
            transplants
                .iter()
                .filter(|t| t.old_offset != t.new_offset)
                .filter_map(|t| {
                    section
                        .out_off
                        .and_then(|at| at.checked_add(u64::from(t.old_offset)))
                })
        })
        .collect();
    if moved.is_empty() && plan.repairs.is_empty() {
        return Ok(());
    }
    let (header, sections) = super::section_table(map)?;
    let word = if header.ident[4] == ELFCLASS64 { 8 } else { 4 };
    let big = header.ident[5] == ELFDATA2MSB;
    let mut addresses = Vec::with_capacity(moved.len());
    let mut writable = false;
    for (offset, width, repair) in moved.into_iter().map(|offset| (offset, 1u64, false)).chain(
        plan.repairs
            .iter()
            .map(|write| (write.output_offset, u64::from(write.width), true)),
    ) {
        let section = sections.iter().find(|s| {
            offset >= s.sh_offset
                && offset - s.sh_offset < s.sh_size
                && s.sh_flags & SHF_ALLOC != 0
                && s.sh_type != SHT_NOBITS
        });
        if let Some(section) = section {
            writable |= section.sh_flags & SHF_WRITE != 0;
            let address = section
                .sh_addr
                .checked_add(offset - section.sh_offset)
                .context("moved loader site address overflows")?;
            if repair {
                let end = address
                    .checked_add(width)
                    .context("code repair address overflows")?;
                addresses.extend(address.saturating_sub(word as u64 - 1)..end);
            } else {
                addresses.push(address);
            }
        }
    }
    // Ordinary dynamic links never relocate read-only code at load time.
    // Consult the tiny dynamic tag table before scanning a large relocation
    // table, while writable code still checks its loader sites directly.
    if !writable {
        let mut textrel = false;
        for section in sections.iter().filter(|s| s.sh_type == SHT_DYNAMIC) {
            for entry in section_bytes(map, section)?.chunks_exact(2 * word) {
                let tag = read(&entry[..word], big) as i64;
                textrel |= tag == DT_TEXTREL
                    || tag == DT_FLAGS && read(&entry[word..], big) & DF_TEXTREL != 0;
            }
        }
        if !textrel {
            return Ok(());
        }
    }
    addresses.sort_unstable();
    let check = |address| -> Result<()> {
        ensure!(
            addresses.binary_search(&address).is_err(),
            "a code repair or moved field needs refreshed loader relocation metadata"
        );
        Ok(())
    };
    for section in sections.iter().filter(|s| {
        s.sh_flags & SHF_ALLOC != 0
            && matches!(
                s.sh_type,
                SHT_REL | SHT_RELA | SHT_RELR | SHT_AARCH64_AUTH_RELR
            )
    }) {
        let bytes = section_bytes(map, section)?;
        let relr = matches!(section.sh_type, SHT_RELR | SHT_AARCH64_AUTH_RELR);
        let stride = if relr {
            word
        } else if section.sh_type == SHT_RELA {
            3 * word
        } else {
            2 * word
        };
        ensure!(
            bytes.len() % stride == 0,
            "malformed loader relocation section"
        );
        let mut base = 0u64;
        for record in bytes.chunks_exact(stride) {
            let value = read(&record[..word], big);
            if !relr {
                check(value)?;
            } else if value & 1 == 0 {
                check(value)?;
                base = value
                    .checked_add(word as u64)
                    .context("RELR address overflows")?;
            } else {
                for bit in 1..word * 8 {
                    if value & (1 << bit) != 0 {
                        check(
                            base.checked_add(((bit - 1) * word) as u64)
                                .context("RELR bitmap address overflows")?,
                        )?;
                    }
                }
                base = base
                    .checked_add(((word * 8 - 1) * word) as u64)
                    .context("RELR bitmap end overflows")?;
            }
        }
    }
    Ok(())
}

fn section_bytes<'a>(map: &'a [u8], section: &bald_elf_abi::Shdr) -> Result<&'a [u8]> {
    let start = usize::try_from(section.sh_offset)?;
    let end = start
        .checked_add(usize::try_from(section.sh_size)?)
        .context("loader section overflows")?;
    map.get(start..end).context("truncated loader section")
}

fn read(bytes: &[u8], big: bool) -> u64 {
    if big {
        bytes.iter().fold(0, |v, b| (v << 8) | u64::from(*b))
    } else {
        bytes.iter().rev().fold(0, |v, b| (v << 8) | u64::from(*b))
    }
}
