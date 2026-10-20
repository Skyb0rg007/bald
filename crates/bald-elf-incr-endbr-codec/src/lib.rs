//! Authenticated landing-pad owner records and selected scalar bindings.
#![forbid(unsafe_code)]
pub mod references;
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_elf_incr_cet_state::Target;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub offset: u64,
    pub section: u32,
    pub value: u64,
    pub rewritten: bool,
    pub complete: bool,
    pub baseline: Target,
}
/// At most two qualified physical heads; no allocation per relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Targets([u64; 2]);
impl Targets {
    pub fn from_slice(values: &[u64]) -> Option<Self> {
        if values.len() > 2 || values.contains(&u64::MAX) {
            return None;
        }
        let mut result = Self([u64::MAX; 2]);
        result.0[..values.len()].copy_from_slice(values);
        Some(result)
    }
    pub fn iter(&self) -> std::slice::Iter<'_, u64> {
        self.0[..self.len()].iter()
    }
    pub fn len(&self) -> usize {
        self.0.iter().position(|&v| v == u64::MAX).unwrap_or(2)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn clear(&mut self) {
        self.0 = [u64::MAX; 2];
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&u64) -> bool) {
        let mut n = 0;
        for i in 0..self.len() {
            if keep(&self.0[i]) {
                self.0[n] = self.0[i];
                n += 1;
            }
        }
        self.0[n..].fill(u64::MAX);
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub section: u32,
    pub ordinal: u32,
    pub targets: Targets,
    pub direct: bool,
    pub plain: bool,
    pub executable: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub index: u32,
    pub address: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub bindings: Vec<Binding>,
    pub name: String,
    pub heads: Vec<Head>,
    pub references: Vec<Reference>,
    pub owner: Option<u32>,
}
pub fn encode(members: &[Member]) -> Vec<u8> {
    let size = 16
        + members
            .iter()
            .map(|member| 25 + member.name.len() + 21 * member.heads.len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"BENDMR08");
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
        for head in &member.heads {
            if head.baseline.count != 0 {
                out.extend_from_slice(&head.baseline.count.to_le_bytes());
            }
        }
        out.extend_from_slice(
            &member
                .owner
                .map_or(0, |owner| u64::from(owner) + 1)
                .to_le_bytes(),
        );
        write_usize(&mut out, member.bindings.len());
        for binding in &member.bindings {
            out.extend_from_slice(&binding.index.to_le_bytes());
            out.extend_from_slice(&binding.address.to_le_bytes());
        }
        write_usize(&mut out, member.references.len());
        for reference in &member.references {
            out.extend_from_slice(&reference.section.to_le_bytes());
            out.extend_from_slice(&reference.ordinal.to_le_bytes());
            out.push(
                u8::from(reference.direct)
                    | (u8::from(reference.plain) << 3)
                    | (u8::from(reference.executable) << 4)
                    | (u8::try_from(reference.targets.len()).expect("two targets") << 1),
            );
            for target in reference.targets.iter() {
                out.extend_from_slice(&target.to_le_bytes());
            }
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
        slot[N - 1] = u8::from(head.rewritten)
            | (u8::from(head.complete) << 1)
            | (u8::from(head.baseline.hard) << 2)
            | (u8::from(head.baseline.raw) << 3)
            | (u8::from(head.baseline.count != 0) << 4);
    }
}
pub fn decode(bytes: &[u8]) -> Option<Vec<Member>> {
    let mut c = Cursor::new(bytes.strip_prefix(b"BENDMR08")?);
    let members = c.list(25, |c| {
        let name = c.string()?;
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
            let offset = if wide {
                u64::from_le_bytes(c.array()?)
            } else {
                base.checked_add(u64::from(u32::from_le_bytes(c.array()?)))?
            };
            let section = u32::from_le_bytes(c.array()?);
            let value = if values {
                u64::from_le_bytes(c.array()?)
            } else {
                0
            };
            let flags = c.array::<1>()?[0];
            if flags & !31 != 0 {
                return None;
            }
            heads.push(Head {
                baseline: Target {
                    count: u64::from(flags & 16 != 0),
                    hard: flags & 4 != 0,
                    raw: flags & 8 != 0,
                },
                offset,
                section,
                value,
                rewritten: flags & 1 != 0,
                complete: flags & 2 != 0,
            });
        }
        if heads
            .windows(2)
            .any(|pair| pair[0].offset >= pair[1].offset)
        {
            return None;
        }
        for head in &mut heads {
            if head.baseline.count != 0 {
                head.baseline.count = c.word()?;
                if head.baseline.count == 0 {
                    return None;
                }
            }
        }
        let owner = match c.word()? {
            0 => None,
            n => Some(u32::try_from(n - 1).ok()?),
        };
        let bindings = c.list(12, |c| {
            Some(Binding {
                index: u32::from_le_bytes(c.array::<4>()?),
                address: c.word()?,
            })
        })?;
        if bindings.windows(2).any(|p| p[0].index >= p[1].index) {
            return None;
        }
        let references = c.list(17, |c| {
            let section = u32::from_le_bytes(c.array()?);
            let ordinal = u32::from_le_bytes(c.array()?);
            let flags = c.array::<1>()?[0];
            if flags & !31 != 0 || flags & 1 != 0 && flags & 16 == 0 {
                return None;
            }
            let count = usize::from((flags >> 1) & 3);
            if !(1..=2).contains(&count) {
                return None;
            }
            let mut values = [0; 2];
            for value in &mut values[..count] {
                *value = c.word()?;
            }
            Some(Reference {
                section,
                ordinal,
                targets: Targets::from_slice(&values[..count])?,
                direct: flags & 1 != 0,
                plain: flags & 8 != 0,
                executable: flags & 16 != 0,
            })
        })?;
        if references
            .windows(2)
            .any(|p| (p[0].section, p[0].ordinal) >= (p[1].section, p[1].ordinal))
        {
            return None;
        }
        Some(Member {
            bindings,
            name,
            heads,
            references,
            owner,
        })
    })?;
    c.is_done().then_some(members)
}
