//! Capture an archive's small composition before its dominant member is copied.
use bald_input_fingerprint::archive::{LEAST, Member};
use bald_input_fingerprint::{WIDE, probe_hash};
use std::ops::Range;
use std::sync::Arc;

pub struct Proof {
    member: Range<usize>,
    envelope: Vec<u8>,
    slot: usize,
    members: Arc<[Member]>,
    identity: (usize, usize),
    known: usize,
}

impl Proof {
    /// Capture while the caller's saved metadata still matches the input.
    /// The physical member includes its BSD inline name. Its raw XXH3 will
    /// arrive from the copy; all other bytes are outside `body` and at most 64 KiB.
    pub fn capture(data: &[u8], body: &Range<usize>, suffix: usize) -> Option<Self> {
        if !(LEAST..=WIDE).contains(&data.len())
            || !data.starts_with(bald_ar::ARCHIVE_MAGIC)
            || body.start > body.end
            || body.end > data.len()
            || body.start.checked_add(data.len() - body.end)? > 64 << 10
        {
            return None;
        }
        let mut ranges = Vec::with_capacity(16);
        let mut names = &[][..];
        let (mut at, mut known) = (8, None);
        for _ in 0..16 {
            if at == data.len() {
                break;
            }
            let header = bald_ar::Header::at(data, at).ok()?;
            let member = header.regular_member(data, &mut names)?;
            let range = header.body_start()..member.offset.checked_add(member.data.len())?;
            if range.start <= body.start && body.end.checked_add(suffix)? <= range.end {
                if known.replace(ranges.len()).is_some() {
                    return None;
                }
                // A BSD inline name can make the physical payload an archive,
                // whose recursive probe digest is not its raw fused XXH3.
                if range.len() >= LEAST && data[range.clone()].starts_with(bald_ar::ARCHIVE_MAGIC) {
                    return None;
                }
            } else if range.start < body.end && body.start < range.end {
                return None;
            }
            ranges.push(range);
            if member.next <= at {
                return None;
            }
            at = member.next;
        }
        if at != data.len() {
            return None;
        }
        let known = known?;
        let mut envelope = Vec::with_capacity(15 + 8 + 16 * 69);
        envelope.extend_from_slice(b"members");
        envelope.extend_from_slice(&(data.len() as u64).to_le_bytes());
        let (mut at, mut slot) = (0, 0);
        let mut members = Vec::with_capacity(ranges.len());
        for (index, range) in ranges.iter().enumerate() {
            envelope.extend_from_slice(&data[at..range.start]);
            let hash = if index == known {
                slot = envelope.len();
                0
            } else {
                probe_hash(&data[range.clone()])
            };
            envelope.extend_from_slice(&hash.to_le_bytes());
            members.push((range.start, range.len(), hash));
            at = range.end;
        }
        envelope.extend_from_slice(&data[at..]);
        Some(Self {
            member: ranges[known].clone(),
            envelope,
            slot,
            members: members.into(),
            known,
            identity: (data.as_ptr() as usize, data.len()),
        })
    }

    pub fn range(&self) -> Range<usize> {
        self.member.clone()
    }

    /// Finish from the copied member's raw XXH3. No input byte is read: `data`
    /// supplies only its pointer and length for the ordinary archive memo.
    pub fn finish(&self, data: &[u8], member: u128) -> u64 {
        assert_eq!((data.as_ptr() as usize, data.len()), self.identity);
        let member = fold(member);
        let mut whole = twox_hash::XxHash3_128::new();
        whole.write(&self.envelope[..self.slot]);
        whole.write(&member.to_le_bytes());
        whole.write(&self.envelope[self.slot + 8..]);
        let hash = fold(whole.finish_128());
        let mut members = Arc::clone(&self.members);
        Arc::make_mut(&mut members)[self.known].2 = member;
        bald_input_fingerprint::archive::note(data, hash, members);
        hash
    }
}

fn fold(wide: u128) -> u64 {
    let hash = wide as u64 ^ (wide >> 64) as u64;
    if hash == 0 { 1 } else { hash }
}
