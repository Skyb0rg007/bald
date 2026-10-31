//! Join GNU's separately quoted dotted identifiers before the borrowed lexer.
pub(super) fn normalize(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut at = 0;
    while at < data.len() {
        if data[at] == b';' {
            let start = at;
            while at < data.len() && data[at] != b'\n' { at += 1; }
            out.extend_from_slice(&data[start..at]);
            continue;
        }
        if data[at].is_ascii_whitespace() || matches!(data[at], b'=' | b',' | b';') {
            out.push(data[at]);
            at += 1;
            continue;
        }
        let start = at;
        let mut parts = Vec::new();
        let mut quoted = false;
        loop {
            let begin = at;
            if matches!(data[at], b'\'' | b'"') {
                let quote = data[at];
                at += 1;
                let content = at;
                while at < data.len() && data[at] != quote {
                    at += 1;
                }
                if at == data.len() {
                    out.extend_from_slice(&data[start..]);
                    return out;
                }
                parts.push(&data[content..at]);
                quoted = true;
                at += 1;
            } else {
                while at < data.len()
                    && !data[at].is_ascii_whitespace()
                    && !matches!(data[at], b'.' | b'=' | b',' | b';' | b'\'' | b'"')
                {
                    at += 1;
                }
                parts.push(&data[begin..at]);
            }
            if data.get(at) != Some(&b'.') {
                break;
            }
            at += 1;
            if at == data.len() {
                parts.push(b"");
                break;
            }
        }
        if parts.len() > 1 && quoted {
            out.push(b'"');
            for (index, part) in parts.iter().enumerate() {
                if index != 0 {
                    out.push(b'.');
                }
                out.extend_from_slice(part);
            }
            out.push(b'"');
        } else {
            out.extend_from_slice(&data[start..at]);
        }
        if at == start {
            out.push(data[at]);
            at += 1;
        }
    }
    out
}
