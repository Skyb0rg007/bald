//! Selection facts from linking metadata, excluding data placement and sizing.
use bald_relink_reuse::Key;
use bald_wasm_binary::binary::Reader;
pub fn append(key: &mut Key, bytes: &[u8], geometry: Option<bool>) -> Option<()> {
    if geometry == Some(false) {
        key.word(0);
        key.bytes(bytes);
        return Some(());
    }
    let mut reader = Reader::new(bytes);
    let mut normalized = Key::with_capacity(192);
    normalized.word(u64::from(reader.u32().ok()?));
    let mut geometry = false;
    while !reader.done() {
        let id = reader.byte().ok()?;
        let payload = reader.blob().ok()?;
        normalized.word(u64::from(id));
        let mut sub = Reader::new(payload);
        match id {
            5 => {
                let count = sub.u32().ok()?;
                geometry |= count != 0;
                normalized.word(u64::from(count));
                for _ in 0..count {
                    normalized.compact_bytes(sub.blob().ok()?);
                    sub.u32().ok()?; // current segment alignment is not selection
                    normalized.word(u64::from(sub.u32().ok()?));
                }
            }
            6 | 7 => {
                normalized.bytes(payload);
                continue;
            }
            8 => {
                let count = sub.u32().ok()?;
                normalized.word(u64::from(count));
                for _ in 0..count {
                    let kind = sub.byte().ok()?;
                    let flags = sub.u32().ok()?;
                    normalized.word(u64::from(kind) | (u64::from(flags) << 8));
                    let undefined = flags & 0x10 != 0;
                    match kind {
                        0 | 2 | 4 | 5 => {
                            normalized.word(u64::from(sub.u32().ok()?));
                            if !undefined || flags & 0x40 != 0 {
                                normalized.compact_bytes(sub.blob().ok()?);
                            }
                        }
                        1 => {
                            normalized.compact_bytes(sub.blob().ok()?);
                            let common = flags & 3 == 3;
                            if !undefined {
                                geometry = true;
                                if !common {
                                    normalized.word(u64::from(sub.u32().ok()?));
                                    sub.address(true).ok()?; // symbol offset
                                }
                                sub.address(true).ok()?; // symbol size
                                if common {
                                    sub.byte().ok()?;
                                } // common alignment
                            }
                        }
                        3 => normalized.word(u64::from(sub.u32().ok()?)),
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        sub.finish().ok()?;
    }
    key.word(u64::from(geometry));
    if geometry {
        key.bytes(&normalized.finish());
    } else {
        key.bytes(bytes);
    }
    Some(())
}
