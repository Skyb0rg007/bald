use bald_cache_codec::{Cursor, write_blob, write_usize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub offset: u64,
    pub section: u32,
    pub value: u64,
    pub rewritten: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub heads: Vec<Head>,
}
pub fn encode(members: &[Member]) -> Vec<u8> {
    let size = 16
        + members
            .iter()
            .map(|member| 25 + member.name.len() + 21 * member.heads.len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"BENDMR03");
    write_usize(&mut out, members.len());
    for member in members {
        write_blob(&mut out, member.name.as_bytes());
        write_usize(&mut out, member.heads.len());
        let base = member.heads.first().map_or(0, |head| head.offset);
        let wide = member.heads.last().is_some_and(|head| {
            head.offset
                .checked_sub(base)
                .is_none_or(|delta| delta > u64::from(u32::MAX))
        });
        let values = member.heads.iter().any(|head| head.value != 0);
        out.push(u8::from(values) | (u8::from(wide) << 1));
        out.extend_from_slice(&base.to_le_bytes());
        match (wide, values) {
            (false, false) => rows::<9, false, false>(&mut out, &member.heads, base),
            (false, true) => rows::<17, false, true>(&mut out, &member.heads, base),
            (true, false) => rows::<13, true, false>(&mut out, &member.heads, base),
            (true, true) => rows::<21, true, true>(&mut out, &member.heads, base),
        }
    }
    out
}
fn rows<const N: usize, const WIDE: bool, const VALUES: bool>(
    out: &mut Vec<u8>,
    heads: &[Head],
    base: u64,
) {
    let start = out.len();
    out.resize(start + N * heads.len(), 0);
    for (slot, head) in out[start..].as_chunks_mut::<N>().0.iter_mut().zip(heads) {
        let word = if WIDE { 8 } else { 4 };
        if WIDE {
            slot[..8].copy_from_slice(&head.offset.to_le_bytes());
        } else {
            slot[..4].copy_from_slice(
                &u32::try_from(head.offset - base)
                    .expect("narrow coordinate")
                    .to_le_bytes(),
            );
        }
        slot[word..word + 4].copy_from_slice(&head.section.to_le_bytes());
        if VALUES {
            slot[word + 4..word + 12].copy_from_slice(&head.value.to_le_bytes());
        }
        slot[N - 1] = u8::from(head.rewritten);
    }
}
pub fn decode(bytes: &[u8]) -> Option<Vec<Member>> {
    let mut c = Cursor::new(bytes.strip_prefix(b"BENDMR03")?);
    let mut members = Vec::new();
    for _ in 0..c.count(25)? {
        let name = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let count = c.num()?;
        let flags = c.array::<1>()?[0];
        if flags & !3 != 0 {
            return None;
        }
        let (wide, values) = (flags & 2 != 0, flags & 1 != 0);
        let base = u64::from_le_bytes(c.array()?);
        let width = if wide { 8 } else { 4 };
        let stride = width + 5 + if values { 8 } else { 0 };
        if count > c.remaining_len() / stride {
            return None;
        }
        let mut heads = Vec::with_capacity(count);
        for _ in 0..count {
            heads.push(Head {
                offset: if wide {
                    u64::from_le_bytes(c.array()?)
                } else {
                    base.checked_add(u64::from(u32::from_le_bytes(c.array()?)))?
                },
                section: u32::from_le_bytes(c.array()?),
                value: if values {
                    u64::from_le_bytes(c.array()?)
                } else {
                    0
                },
                rewritten: match c.array::<1>()?[0] {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            });
        }
        if heads
            .windows(2)
            .any(|pair| pair[0].offset >= pair[1].offset)
        {
            return None;
        }
        members.push(Member { name, heads });
    }
    c.is_done().then_some(members)
}
