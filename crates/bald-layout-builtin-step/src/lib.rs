//! One built-in ELF layout transition, retained by its incoming state.
use bald_args_elf::Magic;
use bald_arithmetic::checked_align_up_pow2 as align_up;
use bald_elf_types::{SHF_TLS, SHF_WRITE};
use bald_layout_merge_types::OutputSection;
use bald_relink_reuse::{Key, Session};

pub struct Step<'a> {
    pub section: &'a mut OutputSection,
    pub magic: Magic,
    pub page: u64,
    pub relro: bool,
    pub segment_address: u64,
    pub segment_offset: u64,
    pub address: &'a mut u64,
    pub offset: &'a mut u64,
    pub relro_start: &'a mut Option<u64>,
    pub relro_end: &'a mut u64,
    pub previous_relro: &'a mut bool,
    pub wrote_writable: &'a mut bool,
}
fn snapshot(s: &Step<'_>) -> [u64; 10] {
    [
        s.section.addr,
        s.section.lma,
        s.section.offset,
        *s.address,
        *s.offset,
        s.relro_start.unwrap_or(0),
        u64::from(s.relro_start.is_some()),
        *s.relro_end,
        u64::from(*s.previous_relro),
        u64::from(*s.wrote_writable),
    ]
}
pub fn place(s: Step<'_>, session: Option<&Session>) -> Option<()> {
    let key = session.map(|_| {
        let mut k = Key::default();
        k.bytes(b"elf-address-step-v1");
        k.bytes(format!("{:?}", s.magic).as_bytes());
        for word in [
            s.page,
            u64::from(s.relro),
            s.segment_address,
            s.segment_offset,
            s.section.flags,
            u64::from(s.section.sh_type),
            s.section.align,
            s.section.size,
        ] {
            k.word(word);
        }
        // Initial section addresses are overwritten and are not dependencies.
        for word in &snapshot(&s)[3..] {
            k.word(*word);
        }
        k.finish()
    });
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan("address-regions", key)
        && bytes.len() == 80
    {
        let words: Vec<_> = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|v| u64::from_le_bytes(*v))
            .collect();
        s.section.addr = words[0];
        s.section.lma = words[1];
        s.section.offset = words[2];
        *s.address = words[3];
        *s.offset = words[4];
        *s.relro_start = (words[6] != 0).then_some(words[5]);
        *s.relro_end = words[7];
        *s.previous_relro = words[8] != 0;
        *s.wrote_writable = words[9] != 0;
        session.accept_plan("address-regions", key, bytes);
        return Some(());
    }
    if s.magic == Magic::NMagic && !*s.wrote_writable && s.section.flags & SHF_WRITE != 0 {
        *s.wrote_writable = true;
        let aligned = align_up(*s.address, s.page)?;
        *s.offset = s.offset.checked_add(aligned - *s.address)?;
        *s.address = aligned;
    }
    if s.section.flags & SHF_TLS != 0 && s.section.is_nobits() {
        s.section.addr = align_up(*s.address, s.section.align)?;
        s.section.addr.checked_add(s.section.size)?;
        s.section.lma = s.section.addr;
        s.section.offset = *s.offset;
    } else {
        let this_relro = s.relro && (s.section.size > 0 || *s.previous_relro);
        if *s.previous_relro && !this_relro {
            let aligned = align_up(*s.address, s.page)?;
            *s.offset = s.offset.checked_add(aligned - *s.address)?;
            *s.address = aligned;
            *s.relro_end = *s.address;
        }
        *s.previous_relro = this_relro;
        let pad = align_up(*s.address, s.section.align)? - *s.address;
        *s.address = s.address.checked_add(pad)?;
        s.section.addr = *s.address;
        s.section.lma = *s.address;
        if s.section.is_nobits() {
            s.section.offset = *s.offset;
        } else {
            *s.offset = s.offset.checked_add(pad)?.max(
                s.segment_offset
                    .checked_add(s.address.checked_sub(s.segment_address)?)?,
            );
            s.section.offset = *s.offset;
            *s.offset = s.offset.checked_add(s.section.size)?;
        }
        *s.address = s.address.checked_add(s.section.size)?;
        if this_relro {
            s.relro_start.get_or_insert(s.section.addr);
            *s.relro_end = *s.address;
        }
    }
    if let Some((session, key)) = session.zip(key) {
        session.record(
            key,
            &snapshot(&s)
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect::<Vec<_>>(),
        );
    }
    Some(())
}
