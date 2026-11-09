//! Cold GNU TLSDESC planning. Normal GOT lookups keep their existing offsets.
use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::OutSecs;
use bald_layout_types::PltSections;
use bald_tlsdesc_types::{Layout, Lazy};

pub fn count(got: &GotTable, arch: Arch, lld: bool, shared: bool) -> u64 {
    if lld || !shared || !(arch == Arch::X86_64 || arch.is_aarch64() || arch.is_arm()) || got.only_indexed_addresses() {
        return 0;
    }
    got.entries.iter().filter(|(entry, _)| matches!(entry, GotEntry::TlsDesc(_))).count() as u64
}

#[cold]
pub fn configure(
    got: &mut GotTable,
    outsecs: &mut OutSecs,
    plt: Option<PltSections>,
    count: u64,
    arch: Arch,
    now: bool,
) -> Option<Box<Layout>> {
    if count == 0 {
        return None;
    }
    let mut result = Layout { count, lazy: None };
    if !now {
        let plt = plt.expect("lazy TLS descriptors have a PLT header");
        let code = plt.lazy.unwrap_or(plt.code);
        let code_offset = outsecs.secs[code].size;
        let pads = arch.is_aarch64() && plt.header_ibt;
        outsecs.secs[code].size += if arch == Arch::X86_64 { 16 } else { 32 + u64::from(pads) * 16 };
        let descriptors = outsecs.secs[plt.got].size;
        outsecs.secs[plt.got].size += count * got.word * 2;
        let resolver = got.size - count * got.word * 2;
        let mut ordinary = got.entries.first().map_or(0, |entry| entry.1);
        let mut descriptor = resolver + got.word;
        let word = got.word;
        got.remap_offsets(|entry, _| {
            let cursor = if matches!(entry, GotEntry::TlsDesc(_)) { &mut descriptor } else { &mut ordinary };
            let offset = *cursor;
            *cursor += entry.size(word);
            offset
        });
        got.size = resolver + got.word;
        result.lazy = Some(Lazy { code, code_offset, got_plt: plt.got, descriptors, resolver, pads });
    }
    Some(Box::new(result))
}

#[cold]
pub fn rebase(got: &mut GotTable, plan: &Layout, outsecs: &[OutputSection], got_addr: u64) {
    if let Some(lazy) = plan.lazy {
        let mut next = (outsecs[lazy.got_plt].addr + lazy.descriptors).wrapping_sub(got_addr);
        let stride = got.word * 2;
        got.remap_offsets(|entry, offset| {
            if matches!(entry, GotEntry::TlsDesc(_)) {
                let result = next;
                next = next.wrapping_add(stride);
                result
            } else {
                offset
            }
        });
    }
}

#[cold]
pub fn write_code(
    out: &mut [u8],
    plan: &Layout,
    sections: &[OutputSection],
    arch: Arch,
    got_addr: u64,
) -> anyhow::Result<()> {
    let Some(lazy) = plan.lazy else { return Ok(()) };
    let code = &sections[lazy.code];
    let got = &sections[lazy.got_plt];
    if code.is_nobits() || got.is_nobits() {
        return Ok(());
    }
    let start = (got.offset.get() + lazy.descriptors) as usize;
    let bytes = (plan.count * arch.word_size() * 2) as usize;
    out.get_mut(start..start + bytes).ok_or_else(|| anyhow::anyhow!("TLS descriptor table exceeds output"))?.fill(0);
    let resolver = got_addr + lazy.resolver;
    // The resolver slot can sit in a script-merged output section.
    let host = sections
        .iter()
        .find(|s| !s.is_nobits() && s.addr <= resolver && resolver + arch.word_size() <= s.addr + s.size)
        .ok_or_else(|| anyhow::anyhow!("TLS resolver slot has no output section"))?;
    let at = (host.offset.get() + resolver - host.addr) as usize;
    out.get_mut(at..at + arch.word_size() as usize)
        .ok_or_else(|| anyhow::anyhow!("TLS resolver slot exceeds output"))?
        .fill(0);
    let address = code.addr + lazy.code_offset;
    let at = (code.offset.get() + lazy.code_offset) as usize;
    if arch == Arch::X86_64 {
        let push = i32::try_from(i128::from(got.addr + 8) - i128::from(address + 10))?;
        let jump = i32::try_from(i128::from(resolver) - i128::from(address + 16))?;
        let bytes = out.get_mut(at..at + 16).ok_or_else(|| anyhow::anyhow!("TLS resolver PLT exceeds output"))?;
        bytes[..6].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x35]);
        bytes[6..10].copy_from_slice(&push.to_le_bytes());
        bytes[10..12].copy_from_slice(&[0xff, 0x25]);
        bytes[12..].copy_from_slice(&jump.to_le_bytes());
    } else if arch.is_aarch64() {
        let count = if lazy.pads { 12 } else { 8 };
        let bytes =
            out.get_mut(at..at + count * 4).ok_or_else(|| anyhow::anyhow!("TLS resolver PLT exceeds output"))?;
        for word in bytes.chunks_exact_mut(4) {
            word.copy_from_slice(&0xd503201fu32.to_le_bytes());
        }
        let mut index = 0;
        if lazy.pads {
            bytes[..4].copy_from_slice(&0xd503245fu32.to_le_bytes());
            index = 1;
        }
        let pc = address + index as u64 * 4;
        let words = [
            0xa9bf0fe2,
            adrp(resolver, pc + 4, 2)?,
            adrp(got.addr, pc + 8, 3)?,
            0xf9400042 | (((resolver & 0xfff) as u32 >> 3) << 10),
            0x91000063 | (((got.addr & 0xfff) as u32) << 10),
            0xd61f0040,
        ];
        for (word, bytes) in words.iter().zip(bytes[index * 4..].chunks_exact_mut(4)) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
    } else if arch.is_arm() {
        let words = [0xe52d2004u32, 0xe59f200c, 0xe59f100c, 0xe79f2002, 0xe081100f, 0xe12fff12];
        let bytes = out.get_mut(at..at + 32).ok_or_else(|| anyhow::anyhow!("TLS resolver PLT exceeds output"))?;
        for (word, bytes) in words.iter().zip(bytes.chunks_exact_mut(4)) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        let first = resolver.wrapping_sub(address + 20) as u32;
        let second = got.addr.wrapping_sub(address + 24) as u32;
        bytes[24..28].copy_from_slice(&if arch.big_endian() { first.to_be_bytes() } else { first.to_le_bytes() });
        bytes[28..32].copy_from_slice(&if arch.big_endian() { second.to_be_bytes() } else { second.to_le_bytes() });
    }
    Ok(())
}
fn adrp(target: u64, place: u64, register: u32) -> anyhow::Result<u32> {
    let pages = (i128::from(target >> 12) - i128::from(place >> 12)) as i64;
    anyhow::ensure!((-(1 << 20)..1 << 20).contains(&pages), "TLS resolver PLT page is out of range");
    let bits = pages as u32 & 0x1fffff;
    Ok(0x90000000 | (bits & 3) << 29 | (bits >> 2) << 5 | register)
}

#[cfg(test)]
mod tests {
    use super::{configure, count, rebase};
    use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};
    use bald_got_types::{GotEntry, GotTable, GotTarget};
    use bald_layout_script_types::OutSecs;
    use bald_layout_types::PltSections;

    #[test]
    fn authenticated_descriptors_keep_their_existing_eager_policy() {
        let mut got = GotTable::new(Arch::Aarch64);
        let target = GotTarget::global(bald_input_types::GlobalId::from_u32(0));
        got.add(GotEntry::AuthTlsDesc(target));
        assert_eq!(count(&got, Arch::Aarch64, false, true), 0);
        got.add(GotEntry::TlsDesc(target));
        assert_eq!(count(&got, Arch::Aarch64, false, true), 1);
        assert_eq!(count(&got, Arch::X86_64, false, true), 1);
        assert_eq!(count(&got, Arch::Aarch64, true, true), 0);
        assert_eq!(count(&got, Arch::Aarch64, false, false), 0);
        assert_eq!(count(&got, Arch::Riscv64, false, true), 0);
    }

    #[test]
    fn partition_rebases_both_forward_and_backward_without_moving_normal_slots() {
        let mut sections = OutSecs::default();
        let code = sections.get_payload_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
        sections.secs[code].size = 16;
        let table = sections.get_payload_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        sections.secs[table].size = 24;
        let relocations = sections.get_payload_sec(b".rela.plt", SHF_ALLOC, bald_elf_types::SHT_RELA);
        let plt = PltSections {
            lazy: None,
            code,
            got: table,
            relocations,
            header_size: 16,
            entry_size: 16,
            ibt: false,
            header_ibt: false,
            pac: false,
            retpoline: false,
            thumb: false,
        };
        let mut got = GotTable::new(Arch::X86_64);
        let normal = GotEntry::Addr(GotTarget::global(bald_input_types::GlobalId::from_u32(0)));
        let descriptor = GotEntry::TlsDesc(GotTarget::global(bald_input_types::GlobalId::from_u32(1)));
        let later = GotEntry::TpOff(GotTarget::global(bald_input_types::GlobalId::from_u32(2)));
        got.add(normal);
        got.add(descriptor);
        got.add(later);
        let plan = configure(&mut got, &mut sections, Some(plt), 1, Arch::X86_64, false).unwrap();
        assert_eq!(got.offset_of(normal).unwrap(), 0);
        assert_eq!(got.offset_of(later).unwrap(), 8);
        assert_eq!(got.size, 24); // Two ordinary words and the lazy resolver.
        for address in [0x1000, 0x9000, 0x1000] {
            sections.secs[table].addr = address;
            rebase(&mut got, &plan, &sections.secs, 0x5000);
            assert_eq!(0x5000u64.wrapping_add(got.offset_of(descriptor).unwrap()), address + 24);
            assert_eq!(got.offset_of(normal).unwrap(), 0);
            assert_eq!(got.offset_of(later).unwrap(), 8);
        }
    }
}
