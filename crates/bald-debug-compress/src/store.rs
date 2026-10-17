//! Compact literal references into the content-proven input shard.
//! References are admitted only after exact comparison with the encoder output.
use memchr::memmem::find;

fn literal(out: &mut Vec<u8>, bytes: &[u8]) {
    if !bytes.is_empty() {
        out.push(0);
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
}
fn full(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(0);
    out.extend_from_slice(bytes);
    out
}
pub(super) fn pack(source: &[u8], bytes: &[u8]) -> Vec<u8> {
    if source.len() < 4096 || bytes.len() < source.len() * 9 / 10 {
        return full(bytes);
    }
    let mut out = vec![1];
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    let (mut cursor, mut source_end, mut failures) = (0, 0, 0);
    let mut previous: Option<(usize, usize)> = None;
    for (index, chunk) in source.chunks(1024).enumerate() {
        let offset = index * 1024;
        let start = cursor + offset - source_end;
        let end = bytes.len().min(start + 64 + chunk.len().min(16));
        let found = bytes
            .get(start..end)
            .and_then(|window| find(window, &chunk[..chunk.len().min(16)]))
            .map(|at| start + at)
            .filter(|&at| bytes.get(at..at + chunk.len()) == Some(chunk));
        let Some(at) = found else {
            failures += 1;
            if failures == 2 {
                return full(bytes);
            }
            continue;
        };
        failures = 0;
        if at == cursor
            && offset == source_end
            && let Some((length_at, length)) = previous
        {
            let length = length + chunk.len();
            out[length_at..length_at + 4].copy_from_slice(&(length as u32).to_le_bytes());
            previous = Some((length_at, length));
        } else {
            literal(&mut out, &bytes[cursor..at]);
            out.push(1);
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            let length_at = out.len();
            out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            previous = Some((length_at, chunk.len()));
        }
        cursor = at + chunk.len();
        source_end = offset + chunk.len();
    }
    literal(&mut out, &bytes[cursor..]);
    if out.len() < bytes.len() + 1 {
        out
    } else {
        full(bytes)
    }
}
fn word(bytes: &[u8], at: &mut usize) -> Option<usize> {
    let end = at.checked_add(4)?;
    let value = u32::from_le_bytes(bytes.get(*at..end)?.try_into().ok()?) as usize;
    *at = end;
    Some(value)
}
pub(super) fn unpack(source: &[u8], bytes: &[u8], minimum: usize) -> Option<Vec<u8>> {
    let (&kind, body) = bytes.split_first()?;
    let limit = source.len().checked_mul(2)?.checked_add(4096)?;
    if body.len() > limit {
        return None;
    }
    if kind == 0 {
        return (body.len() >= minimum && body.len() <= limit).then(|| body.to_vec());
    }
    if kind != 1 {
        return None;
    }
    let mut at = 0;
    let len = word(body, &mut at)?;
    if len < minimum || len > limit {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    while at < body.len() {
        let kind = *body.get(at)?;
        at += 1;
        let start = if kind == 1 { word(body, &mut at)? } else { 0 };
        let size = word(body, &mut at)?;
        if out.len().checked_add(size)? > len {
            return None;
        }
        let part = match kind {
            0 => {
                let end = at.checked_add(size)?;
                let part = body.get(at..end)?;
                at = end;
                part
            }
            1 => source.get(start..start.checked_add(size)?)?,
            _ => return None,
        };
        out.extend_from_slice(part);
    }
    (out.len() == len).then_some(out)
}

#[cfg(test)]
#[path = "../tests/unit/store.rs"]
mod tests;
