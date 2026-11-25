//! Optional environment dependencies in reserved-NUL path records.
const PREFIX: &str = "\0bald-environment\0";
const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn is_probe(path: &str) -> bool {
    path.starts_with(PREFIX)
}

pub fn snapshot(vars: &[bald_env::Var]) -> String {
    let mut record = PREFIX.to_owned();
    for &var in vars {
        record.push_str(var.name());
        record.push('\0');
        match bald_env::get(var) {
            None => record.push('-'),
            Some(value) => {
                for byte in value.as_encoded_bytes() {
                    record.push(HEX[(byte >> 4) as usize] as char);
                    record.push(HEX[(byte & 15) as usize] as char);
                }
            }
        }
        record.push('\0');
    }
    record
}

pub fn matches_probe(record: &str) -> Option<bool> {
    let fields = record.strip_prefix(PREFIX)?;
    if !fields.ends_with('\0') {
        return Some(false);
    }
    let mut fields = fields.split_terminator('\0');
    let mut count = 0;
    while let Some(name) = fields.next() {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some(false);
        }
        let Some(expected) = fields.next() else {
            return Some(false);
        };
        // A variable this build does not read cannot be proven unchanged.
        let Some(var) = bald_env::Var::from_name(name) else {
            return Some(false);
        };
        let matches = match bald_env::get(var) {
            None => expected == "-",
            Some(value) => {
                let bytes = value.as_encoded_bytes();
                expected.len() == bytes.len() * 2
                    && bytes.iter().enumerate().all(|(index, byte)| {
                        expected.as_bytes()[index * 2] == HEX[(byte >> 4) as usize]
                            && expected.as_bytes()[index * 2 + 1] == HEX[(byte & 15) as usize]
                    })
            }
        };
        if !matches {
            return Some(false);
        }
        count += 1;
    }
    Some(count != 0)
}

/// Ordinary manifests read one clear flag, without scanning notes or getenv.
pub fn valid_notes(data: &[u8]) -> bool {
    if bald_binary_read::read_u32_le(data, 12).unwrap_or(0) & 1 == 0 {
        return true;
    }
    let Some(mut decoded) = crate::DecodedCacheNotes::decode(data, 0) else {
        return false;
    };
    for _ in 0..decoded.counts.notes {
        if decoded.cursor.next_note().is_none() {
            return false;
        }
    }
    let mut observed = false;
    for _ in 0..decoded.counts.misses {
        let Some(path) = decoded.cursor.next_path() else {
            return false;
        };
        if let Some(matches) = matches_probe(path.path) {
            if !matches {
                return false;
            }
            observed = true;
        }
    }
    observed
}
