//! The retained selection as fixed-width little-endian fields. A large
//! closure's report holds one symbol name per extracted member; as JSON
//! number arrays these cost more to read back than extraction itself.
use bald_input_types::FileId;
use bald_resolve_extract_types::{WhyExtract, WhyReferrer};

fn word(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn encode(
    live: &[bool],
    order: &[usize],
    load_order: Option<&[u32]>,
    load_at: &[(usize, usize)],
    script_undefined: Option<&[bald_script_name::Name]>,
    script_provided: Option<&[(Vec<u8>, usize)]>,
    why: &[WhyExtract<'_>],
) -> Vec<u8> {
    let names: usize = why.iter().map(|why| why.symbol.len()).sum();
    let mut out = Vec::with_capacity(
        24 + script_undefined.map_or(0, |names| names.iter().map(|n| 4 + n.len()).sum::<usize>())
            + live.len()
            + 4 * (order.len() + load_order.map_or(0, <[u32]>::len))
            + 8 * load_at.len()
            + 13 * why.len()
            + names,
    );
    word(&mut out, live.len() as u32);
    out.extend(live.iter().map(|&live| u8::from(live)));
    word(&mut out, order.len() as u32);
    for &id in order {
        word(&mut out, id as u32);
    }
    word(&mut out, load_order.map_or(0, |ranks| ranks.len()) as u32);
    if let Some(ranks) = load_order {
        for &rank in ranks {
            word(&mut out, rank);
        }
    }
    word(&mut out, load_at.len() as u32);
    for &(member, at) in load_at {
        word(&mut out, member as u32);
        word(&mut out, at as u32);
    }
    word(&mut out, script_undefined.map_or(u32::MAX, |names| names.len() as u32));
    if let Some(names) = script_undefined {
        for name in names {
            word(&mut out, name.len() as u32);
            out.extend_from_slice(name.as_bytes());
        }
    }
    word(&mut out, script_provided.map_or(u32::MAX, |names| names.len() as u32));
    if let Some(names) = script_provided {
        for (name, position) in names {
            word(&mut out, name.len() as u32);
            out.extend_from_slice(name);
            word(&mut out, *position as u32);
        }
    }
    word(&mut out, why.len() as u32);
    for why in why {
        word(&mut out, why.member.get());
        match why.referrer {
            WhyReferrer::CommandLine => out.extend_from_slice(&[0; 5]),
            WhyReferrer::File(file) => {
                out.push(1);
                word(&mut out, file.get());
            }
        }
        word(&mut out, why.symbol.len() as u32);
        out.extend_from_slice(why.symbol);
    }
    out
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
    fn word(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    /// A file index below `count`.
    fn file(&mut self, count: usize) -> Option<u32> {
        self.word().filter(|&id| (id as usize) < count)
    }
}

pub(crate) struct Decoded<'link> {
    pub script_provided: Option<Vec<(Vec<u8>, usize)>>,
    pub script_undefined: Option<Vec<bald_script_name::Name>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub load_order: Option<Vec<u32>>,
    pub load_at: Vec<(usize, usize)>,
    pub why: Vec<WhyExtract<'link>>,
}

/// Decode a selection over `count` units, rejecting any malformed or
/// out-of-range record; `copy` moves each symbol name into link storage.
pub(crate) fn decode<'link>(
    bytes: &[u8],
    count: usize,
    mut copy: impl FnMut(&[u8]) -> &'link [u8],
) -> Option<Decoded<'link>> {
    let mut read = Reader(bytes);
    if read.word()? as usize != count {
        return None;
    }
    let live = read.take(count)?.iter().map(|&b| b != 0).collect::<Vec<_>>();
    let orders = read.word()? as usize;
    let mut order = Vec::with_capacity(orders.min(count));
    let mut seen = vec![false; count];
    for _ in 0..orders {
        let id = read.file(count)? as usize;
        if !live[id] || std::mem::replace(&mut seen[id], true) {
            return None;
        }
        order.push(id);
    }
    let ranks = read.word()? as usize;
    let load_order = match ranks {
        0 => None,
        n if n == count => {
            let mut ranks = Vec::with_capacity(count);
            let bound = live.iter().filter(|&&live| live).count();
            let mut seen = vec![false; bound + 1];
            for &is_live in &live {
                let rank = read.word()?;
                if (rank != 0) != is_live || rank as usize > bound {
                    return None;
                }
                if rank != 0 && std::mem::replace(&mut seen[rank as usize], true) {
                    return None;
                }
                ranks.push(rank);
            }
            Some(ranks)
        }
        _ => return None,
    };
    let loads = read.word()? as usize;
    let mut load_at = Vec::with_capacity(loads.min(count));
    if loads > order.len() {
        return None;
    }
    let mut anchored = vec![false; if loads == 0 { 0 } else { count }];
    for _ in 0..loads {
        let member = read.file(count)? as usize;
        let at = read.word()? as usize;
        if !live[member] || !seen[member] || std::mem::replace(&mut anchored[member], true) || at > count {
            return None;
        }
        load_at.push((member, at));
    }
    let script_undefined = match read.word()? {
        u32::MAX => None,
        count if count as usize <= read.0.len() / 4 => {
            let mut names = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let len = read.word()? as usize;
                names.push(read.take(len)?.to_vec().into());
            }
            Some(names)
        }
        _ => return None,
    };
    let script_provided = match read.word()? {
        u32::MAX => None,
        n if n as usize <= read.0.len() / 8 => {
            let mut names = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let len = read.word()? as usize;
                let name = read.take(len)?.to_vec();
                let position = read.word()? as usize;
                if position > count {
                    return None;
                }
                names.push((name, position));
            }
            Some(names)
        }
        _ => return None,
    };
    let whys = read.word()? as usize;
    let mut why = Vec::with_capacity(whys.min(read.0.len() / 13));
    for _ in 0..whys {
        let member = FileId::from_u32(read.file(count)?);
        let referrer = match read.take(1)?[0] {
            0 => {
                read.word()?;
                WhyReferrer::CommandLine
            }
            1 => WhyReferrer::File(FileId::from_u32(read.file(count)?)),
            _ => return None,
        };
        let len = read.word()? as usize;
        why.push(WhyExtract { member, referrer, symbol: copy(read.take(len)?) });
    }
    read.0.is_empty().then_some(Decoded { script_provided, script_undefined, live, order, load_order, load_at, why })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_acceptance_and_negative_proofs_round_trip() {
        for names in [None, Some(vec![]), Some(vec![(b"hook".to_vec(), 1)])] {
            let bytes = encode(&[true], &[], None, &[], None, names.as_deref(), &[]);
            let decoded = decode(&bytes, 1, |s| s.to_vec().leak()).unwrap();
            assert_eq!(decoded.script_provided, names);
            for end in 0..bytes.len() {
                assert!(decode(&bytes[..end], 1, |s| s.to_vec().leak()).is_none());
            }
        }
        let bytes = encode(&[true], &[], None, &[], None, Some(&[(b"hook".to_vec(), 2)]), &[]);
        assert!(decode(&bytes, 1, |s| s.to_vec().leak()).is_none());
    }

    #[test]
    fn exact_load_ranks_round_trip_and_reject_duplicate_ranks() {
        let bytes = encode(&[false, true, true], &[2, 1], Some(&[0, 2, 1]), &[], None, None, &[]);
        let decoded = decode(&bytes, 3, |s| s.to_vec().leak()).unwrap();
        assert_eq!(decoded.load_order.unwrap(), [0, 2, 1]);
        for ranks in [&[0, 1, 1][..], &[0, 1], &[1, 0, 2], &[0, 1, 3]] {
            let bad = encode(&[false, true, true], &[2, 1], Some(ranks), &[], None, None, &[]);
            assert!(decode(&bad, 3, |s| s.to_vec().leak()).is_none());
        }
    }

    #[test]
    fn selections_round_trip_and_reject_malformed_records() {
        let why = [
            WhyExtract { member: FileId::from_u32(2), referrer: WhyReferrer::CommandLine, symbol: b"main" },
            WhyExtract { member: FileId::from_u32(1), referrer: WhyReferrer::File(FileId::from_u32(2)), symbol: b"" },
        ];
        let bytes =
            encode(&[false, true, true], &[2, 1], Some(&[0, 2, 1]), &[(1, 3)], Some(&["new-root".into()]), None, &why);
        let Decoded { live, order, load_order, load_at, script_undefined, script_provided: _, why: decoded } =
            decode(&bytes, 3, |s| s.to_vec().leak()).unwrap();
        assert_eq!(live, [false, true, true]);
        assert_eq!(order, [2, 1]);
        assert_eq!(load_at, [(1, 3)]);
        assert_eq!(load_order.unwrap(), [0, 2, 1]);
        assert_eq!(script_undefined.unwrap(), ["new-root"]);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].symbol, b"main");
        assert!(matches!(decoded[0].referrer, WhyReferrer::CommandLine));
        assert!(matches!(decoded[1].referrer, WhyReferrer::File(f) if f.get() == 2));
        assert!(decode(&bytes, 4, |s| s.to_vec().leak()).is_none());
        let dead = encode(&[false, true, true], &[0], None, &[], None, None, &[]);
        assert!(decode(&dead, 3, |s| s.to_vec().leak()).is_none());
        assert!(decode(&bytes[..bytes.len() - 1], 3, |s| s.to_vec().leak()).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode(&long, 3, |s| s.to_vec().leak()).is_none());
    }

    #[test]
    fn extern_binding_roots_are_lossless_and_legacy_records_fail_closed() {
        for names in [None, Some(Vec::new()), Some(vec![vec![b'x', 0xff].into()])] {
            let bytes = encode(&[true], &[], None, &[], names.as_deref(), None, &[]);
            let restored = decode(&bytes, 1, |s| s.to_vec().leak()).unwrap();
            assert_eq!(restored.script_undefined, names);
            let mut legacy = bytes.clone();
            // Four unit/order/rank/load counts and one live byte precede this proof.
            legacy.drain(17..21);
            assert!(decode(&legacy, 1, |s| s.to_vec().leak()).is_none());
        }
        for positions in [&[(1, 3), (1, 2)][..], &[(0, 1)], &[(1, 4)]] {
            let bad = encode(&[false, true, true], &[2, 1], None, positions, None, None, &[]);
            assert!(decode(&bad, 3, |s| s.to_vec().leak()).is_none());
        }
        let repeated = encode(&[true], &[0, 0], None, &[], None, None, &[]);
        assert!(decode(&repeated, 1, |s| s.to_vec().leak()).is_none());
    }
}
