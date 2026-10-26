//! LLVM text profile records. Keep record bytes intact until their grammar
//! calls for padding removal; numeric fields do not permit outer padding.
use anyhow::{Context, Result, bail, ensure};
use rustc_hash::FxHashMap;

fn trim(bytes: &[u8]) -> &[u8] {
    let space = |b: &u8| matches!(*b, b' ' | b'\t'..=b'\r');
    let start = bytes.iter().position(|b| !space(b)).unwrap_or(bytes.len());
    let end = bytes[start..]
        .iter()
        .rposition(|b| !space(b))
        .map_or(start, |i| start + i + 1);
    &bytes[start..end]
}

fn number(bytes: &[u8], radix: u32) -> Result<u64> {
    let (digits, radix) = if radix != 0 {
        (bytes, radix)
    } else if bytes.starts_with(b"0x") || bytes.starts_with(b"0X") {
        (&bytes[2..], 16)
    } else if bytes.starts_with(b"0b") || bytes.starts_with(b"0B") {
        (&bytes[2..], 2)
    } else if bytes.len() > 1 && bytes[0] == b'0' {
        (&bytes[1..], 8)
    } else {
        (bytes, 10)
    };
    ensure!(!digits.is_empty(), "empty LLVM profile number");
    let mut value = 0u64;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => bail!("invalid LLVM profile number"),
        };
        ensure!(u32::from(digit) < radix, "invalid LLVM profile digit");
        value = value
            .checked_mul(u64::from(radix))
            .and_then(|n| n.checked_add(u64::from(digit)))
            .context("LLVM profile number overflow")?;
    }
    Ok(value)
}

struct Lines<'a> {
    bytes: &'a [u8],
    peeked: Option<&'a [u8]>,
}
impl<'a> Lines<'a> {
    fn peek(&mut self) -> Option<&'a [u8]> {
        if self.peeked.is_some() {
            return self.peeked;
        }
        while !self.bytes.is_empty() {
            let end = memchr::memchr(b'\n', self.bytes).unwrap_or(self.bytes.len());
            let line = &self.bytes[..end];
            self.bytes = &self.bytes[(end + 1).min(self.bytes.len())..];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !line.is_empty() && !line.starts_with(b"#") {
                self.peeked = Some(line);
                break;
            }
        }
        self.peeked
    }
    fn next(&mut self) -> Result<&'a [u8]> {
        self.peek();
        self.peeked.take().context("truncated LLVM text profile")
    }
    fn number(&mut self, radix: u32) -> Result<u64> {
        number(self.next()?, radix)
    }
    fn count(&mut self, radix: u32, limit: usize) -> Result<usize> {
        let count = usize::try_from(self.number(radix)?)?;
        ensure!(count <= limit, "LLVM profile count exceeds input");
        Ok(count)
    }
}

// A bounded endpoint probe uses the same membership proof as the full scan.
// Inspect complete name bytes, but check boundaries against the original data.
fn endpoint_name(bytes: &[u8], name: &[u8], mut at: usize, limit: usize) -> bool {
    while let Some(found) = memchr::memmem::find(&bytes[at..limit], name) {
        let start = at + found;
        let end = start + name.len();
        if (start == 0 || bytes[start - 1] == b'\n')
            && (end == bytes.len() || bytes[end] == b'\n' || bytes[end..].starts_with(b"\r\n"))
        {
            return true;
        }
        at = end;
    }
    false
}

pub fn read(bytes: &[u8]) -> Result<Vec<Vec<Vec<u8>>>> {
    let mut lines = Lines {
        bytes,
        peeked: None,
    };
    let mut traces = Vec::new();
    let mut temporal = false;
    while lines.peek().is_some_and(|line| line.starts_with(b":")) {
        let line = lines.next()?;
        if line.eq_ignore_ascii_case(b":temporal_prof_traces") {
            temporal = true;
            let count = lines.count(0, bytes.len())?;
            ensure!(count <= u32::MAX as usize, "temporal trace count overflow");
            lines.number(0)?; // LLVM replaces the reservoir stream size per block.
            for _ in 0..count {
                lines.number(0)?;
                traces.push(
                    lines
                        .next()?
                        .split(|&b| b == b',')
                        .filter(|n| !n.is_empty())
                        .map(trim)
                        .collect::<Vec<_>>(),
                );
            }
        } else {
            ensure!(
                [
                    b":ir".as_slice(),
                    b":fe",
                    b":csir",
                    b":entry_first",
                    b":not_entry_first",
                    b":instrument_loop_entries",
                    b":single_byte_coverage",
                ]
                .iter()
                .any(|header| line.eq_ignore_ascii_case(header)),
                "invalid LLVM text profile header"
            );
        }
    }
    ensure!(temporal, "LLVM profile contains no temporal traces");
    // Counter profiles may dwarf their startup traces. Track only requested
    // identities so unrelated counters require no name-table allocation.
    let mut names: FxHashMap<&[u8], bool> = traces.iter().flatten().map(|&n| (n, false)).collect();
    let mut remaining = names.len();
    // With a short trace, SIMD searches avoid decoding thousands of unrelated
    // counter records. A nonnumeric line without ':' cannot be a counter,
    // hash, bitmap or value-site record: an exact match is a function name.
    // Ambiguous names and value-target matches use the structured scan below.
    if names.len() <= 4 {
        for (&name, seen) in &mut names {
            if name.is_empty()
                || name.contains(&b':')
                || matches!(name[0], b'#' | b'$' | b'0'..=b'9')
            {
                continue;
            }
            if lines.peeked == Some(name) {
                *seen = true;
                remaining -= 1;
                continue;
            }
            // Prove a nearby final record without scanning a large counter
            // region. A miss retains the ordinary full search below.
            let edge = 256;
            if lines.bytes.len() > edge
                && endpoint_name(
                    lines.bytes,
                    name,
                    lines.bytes.len() - edge,
                    lines.bytes.len(),
                )
            {
                *seen = true;
                remaining -= 1;
                continue;
            }
            let mut at = 0;
            let mut occurs = false;
            while let Some(found) = memchr::memmem::find(&lines.bytes[at..], name) {
                let start = at + found;
                let end = start + name.len();
                occurs = true;
                if (start == 0 || lines.bytes[start - 1] == b'\n')
                    && (end == lines.bytes.len()
                        || lines.bytes[end] == b'\n'
                        || lines.bytes[end..].starts_with(b"\r\n"))
                {
                    *seen = true;
                    remaining -= 1;
                    break;
                }
                at = end;
            }
            if !occurs {
                remaining -= 1;
            }
        }
    }
    while remaining != 0 && lines.peek().is_some() {
        if let Some(seen) = names.get_mut(lines.next()?)
            && !*seen
        {
            remaining -= 1;
            *seen = true;
        }
        lines.number(0)?; // Function hash.
        let count = lines.count(10, bytes.len())?;
        ensure!(count != 0, "LLVM profile has zero counters");
        for _ in 0..count {
            lines.number(10)?;
        }
        if lines.peek().is_some_and(|line| line.starts_with(b"$")) {
            let count = usize::try_from(number(trim(&lines.next()?[1..]), 0)?)?;
            ensure!(count <= bytes.len(), "LLVM bitmap count exceeds input");
            for _ in 0..count {
                ensure!(lines.number(0)? <= 255, "invalid LLVM bitmap byte");
            }
        }
        // A decimal record after counters introduces optional value profiling;
        // otherwise it is the next function name, as in LLVM's reader.
        if let Some(kinds) = lines
            .peek()
            .filter(|line| line.first().is_some_and(u8::is_ascii_digit))
            .and_then(|line| number(line, 10).ok())
        {
            lines.next()?;
            ensure!((1..=3).contains(&kinds), "invalid LLVM value kind count");
            for _ in 0..kinds {
                let kind = lines.number(10)?;
                ensure!(kind <= 2, "invalid LLVM value kind");
                let sites = lines.count(10, bytes.len())?;
                for _ in 0..sites {
                    let count = lines.count(10, bytes.len())?;
                    for _ in 0..count {
                        let line = lines.next()?;
                        let at = line
                            .iter()
                            .rposition(|&b| b == b':')
                            .context("invalid LLVM value record")?;
                        number(&line[at + 1..], 10)?;
                        if kind == 0 {
                            if &line[..at] != b"** External Symbol **"
                                && let Some(seen) = names.get_mut(&line[..at])
                                && !*seen
                            {
                                remaining -= 1;
                                *seen = true;
                            }
                        } else if kind == 1 {
                            number(&line[..at], 10)?;
                        }
                    }
                }
            }
        }
    }
    Ok(traces
        .into_iter()
        .map(|trace| {
            trace
                .into_iter()
                .filter(|name| names.get(name) == Some(&true))
                .map(<[u8]>::to_vec)
                .collect()
        })
        .collect())
}
