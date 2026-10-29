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
    load_at: &[(usize, usize)],
    arrivals: Option<&[usize]>,
    script_undefined: Option<&[bald_script_name::Name]>,
    why: &[WhyExtract<'_>],
) -> Vec<u8> {
    let names: usize = why.iter().map(|why| why.symbol.len()).sum();
    let mut out = Vec::with_capacity(
        24 + script_undefined.map_or(0, |names| {
            names.iter().map(|name| 4 + name.len()).sum::<usize>()
        }) + 8 * load_at.len()
            + live.len()
            + 4 * order.len()
            + arrivals.map_or(0, |events| 4 * events.len())
            + 13 * why.len()
            + names,
    );
    word(&mut out, live.len() as u32);
    out.extend(live.iter().map(|&live| u8::from(live)));
    word(&mut out, order.len() as u32);
    for &id in order {
        word(&mut out, id as u32);
    }
    word(&mut out, load_at.len() as u32);
    for &(member, at) in load_at {
        word(&mut out, member as u32);
        word(&mut out, at as u32);
    }
    word(
        &mut out,
        arrivals.map_or(u32::MAX, |events| events.len() as u32),
    );
    if let Some(events) = arrivals {
        for &input in events {
            word(&mut out, input as u32);
        }
    }
    word(
        &mut out,
        script_undefined.map_or(u32::MAX, |names| names.len() as u32),
    );
    if let Some(names) = script_undefined {
        for name in names {
            word(&mut out, name.len() as u32);
            out.extend_from_slice(name.as_bytes());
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

/// Decode a selection over `count` units, rejecting any malformed or
/// out-of-range record; `copy` moves each symbol name into link storage.
pub(crate) struct Decoded<'link> {
    pub script_undefined: Option<Vec<bald_script_name::Name>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub load_at: Vec<(usize, usize)>,
    pub arrivals: Option<Vec<usize>>,
    pub why: Vec<WhyExtract<'link>>,
}

pub(crate) fn decode<'link>(
    bytes: &[u8],
    count: usize,
    mut copy: impl FnMut(&[u8]) -> &'link [u8],
) -> Option<Decoded<'link>> {
    let mut read = Reader(bytes);
    if read.word()? as usize != count {
        return None;
    }
    let live = read
        .take(count)?
        .iter()
        .map(|&b| b != 0)
        .collect::<Vec<_>>();
    let orders = read.word()? as usize;
    let mut order = Vec::with_capacity(orders.min(count));
    let mut seen = vec![false; count];
    for _ in 0..orders {
        let id = read.file(count)? as usize;
        if !live[id] || seen[id] {
            return None;
        }
        seen[id] = true;
        order.push(id);
    }
    let loads = read.word()? as usize;
    let mut load_at = Vec::with_capacity(loads.min(count));
    if loads > order.len() {
        return None;
    }
    let mut anchored = vec![false; if loads == 0 { 0 } else { count }];
    for _ in 0..loads {
        let member = read.file(count)? as usize;
        let at = read.word()? as usize;
        if !live[member] || !seen[member] || anchored[member] || at > count {
            return None;
        }
        anchored[member] = true;
        load_at.push((member, at));
    }
    let arrivals = match read.word()? {
        u32::MAX => None,
        len if (len as usize) <= count => {
            let events = (0..len)
                .map(|_| read.file(count).map(|id| id as usize))
                .collect::<Option<Vec<_>>>()?;
            if !bald_resolve_load_order::complete(&live, &events) {
                return None;
            }
            Some(events)
        }
        _ => return None,
    };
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
        why.push(WhyExtract {
            member,
            referrer,
            symbol: copy(read.take(len)?),
        });
    }
    read.0.is_empty().then_some(Decoded {
        live,
        order,
        load_at,
        arrivals,
        script_undefined,
        why,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selections_round_trip_and_reject_malformed_records() {
        let why = [
            WhyExtract {
                member: FileId::from_u32(2),
                referrer: WhyReferrer::CommandLine,
                symbol: b"main",
            },
            WhyExtract {
                member: FileId::from_u32(1),
                referrer: WhyReferrer::File(FileId::from_u32(2)),
                symbol: b"",
            },
        ];
        let bytes = encode(
            &[false, true, true],
            &[2, 1],
            &[(1, 3)],
            Some(&[2, 1]),
            Some(&["new-root".into()]),
            &why,
        );
        let Decoded {
            live,
            order,
            load_at,
            arrivals,
            script_undefined,
            why: decoded,
        } = decode(&bytes, 3, |s| s.to_vec().leak()).unwrap();
        assert_eq!(script_undefined.unwrap(), ["new-root"]);
        assert_eq!(load_at, [(1, 3)]);
        assert_eq!(live, [false, true, true]);
        assert_eq!(order, [2, 1]);
        assert_eq!(arrivals.unwrap(), [2, 1]);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].symbol, b"main");
        assert!(matches!(decoded[0].referrer, WhyReferrer::CommandLine));
        assert!(matches!(decoded[1].referrer, WhyReferrer::File(f) if f.get() == 2));
        for invalid in [&[1, 1][..], &[1], &[0, 1], &[1, 3]] {
            let bad = encode(&[false, true, true], &[2, 1], &[], Some(invalid), None, &[]);
            assert!(decode(&bad, 3, |s| s.to_vec().leak()).is_none());
        }
        let fast = encode(&[false, true, true], &[2, 1], &[], None, None, &[]);
        assert!(
            decode(&fast, 3, |s| s.to_vec().leak())
                .unwrap()
                .arrivals
                .is_none()
        );
        let mut legacy = fast.clone();
        let arrival_word = 4 + 3 + 4 + 2 * 4 + 4;
        legacy.drain(arrival_word..arrival_word + 4);
        assert!(decode(&legacy, 3, |s| s.to_vec().leak()).is_none());
        for invalid in [&[(1, 3), (1, 2)][..], &[(0, 1)], &[(1, 4)]] {
            let bad = encode(&[false, true, true], &[2, 1], invalid, None, None, &[]);
            assert!(decode(&bad, 3, |s| s.to_vec().leak()).is_none());
        }
        // Another unit count, a dead ordered unit, truncation and trailing bytes.
        assert!(decode(&bytes, 4, |s| s.to_vec().leak()).is_none());
        let dead = encode(&[false, true, true], &[0], &[], None, None, &[]);
        assert!(decode(&dead, 3, |s| s.to_vec().leak()).is_none());
        assert!(decode(&bytes[..bytes.len() - 1], 3, |s| s.to_vec().leak()).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode(&long, 3, |s| s.to_vec().leak()).is_none());
    }
    #[test]
    fn extern_binding_roots_are_lossless_and_legacy_records_fail_closed() {
        for names in [None, Some(Vec::new()), Some(vec![vec![b'x', 0xff].into()])] {
            let bytes = encode(&[true], &[], &[], None, names.as_deref(), &[]);
            let restored = decode(&bytes, 1, |s| s.to_vec().leak()).unwrap();
            assert_eq!(restored.script_undefined, names);
            assert!(decode(&bytes[..bytes.len() - 1], 1, |s| s.to_vec().leak()).is_none());
        }
        let mut old = encode(&[true], &[], &[], None, None, &[]);
        // v10 had no effective-EXTERN field after its arrival word.
        old.drain(17..21);
        assert!(decode(&old, 1, |s| s.to_vec().leak()).is_none());
    }
}
