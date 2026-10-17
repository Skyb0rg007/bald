//! Public-name spans are independent of their CU's current merged offset.
use anyhow::Result;
use bald_binary_read::endian::Endian;
use bald_output_gdb_symbols::Pub;
use bald_output_gdb_symbols::units::{EncodedUnits, Units};
use bald_relink_reuse::{Key, Session};

pub struct ReusingUnits<'ctx, 'units, 'data> {
    pub encoded: EncodedUnits<'units, 'data>,
    pub reuse: Option<&'ctx Session>,
}
fn span<'a>(bytes: &'a [u8], entry: &[u8]) -> Option<Pub<'a>> {
    let at = u32::from_le_bytes(entry.get(..4)?.try_into().ok()?) as usize;
    let len = u32::from_le_bytes(entry.get(4..8)?.try_into().ok()?) as usize;
    if len == 0 {
        return None;
    }
    Some(Pub {
        name: bytes.get(at..at.checked_add(len)?)?,
        flags: *entry.get(8)?,
        unit_offset: 0,
    })
}
impl<'a> Units<'a> for ReusingUnits<'_, '_, 'a> {
    fn count(&self) -> usize {
        self.encoded.count()
    }
    fn weight(&self, unit: usize) -> usize {
        self.encoded.weight(unit)
    }
    fn read(&self, unit: usize, mut emit: impl FnMut(Pub<'a>)) -> Result<()> {
        let Some(session) = self.reuse else {
            return self.encoded.read(unit, emit);
        };
        let (source, relocated) = self.encoded.units[unit];
        let mut key = Key::default();
        key.bytes(b"gdb-cu-symbols-v1");
        key.bytes(source);
        key.word(match self.encoded.endian {
            Endian::Little => 0,
            Endian::Big => 1,
        });
        let key = key.finish();
        if let Some(bytes) = session.probe_plan("debug-cu-symbols", key)
            && let Some((head, body)) = bytes.split_first_chunk::<8>()
            && body.len().is_multiple_of(9)
            && body
                .as_chunks::<9>()
                .0
                .iter()
                .all(|entry| span(source, entry).is_some())
        {
            let offset = relocated.unwrap_or(u64::from_le_bytes(*head));
            for entry in body.as_chunks::<9>().0 {
                let mut entry = span(source, entry).expect("all spans checked before emission");
                entry.unit_offset = offset;
                emit(entry);
            }
            session.accept_plan("debug-cu-symbols", key, bytes);
            return Ok(());
        }
        // A pub entry occupies at least seven source bytes. Bound the initial
        // reservation so long names never request a large speculative buffer.
        let mut bytes = Vec::with_capacity(8 + source.len().min(64 << 10) / 7 * 9);
        bytes.resize(8, 0);
        let mut unit_offset = 0;
        let mut eligible = true;
        self.encoded.read(unit, |entry| {
            unit_offset = entry.unit_offset;
            let at = entry.name.as_ptr() as usize - source.as_ptr() as usize;
            if let (Ok(at), Ok(len)) = (u32::try_from(at), u32::try_from(entry.name.len())) {
                let mut span = [0; 9];
                span[..4].copy_from_slice(&at.to_le_bytes());
                span[4..8].copy_from_slice(&len.to_le_bytes());
                span[8] = entry.flags;
                bytes.extend_from_slice(&span);
            } else {
                eligible = false;
            }
            emit(entry);
        })?;
        bytes[..8].copy_from_slice(&unit_offset.to_le_bytes());
        if eligible {
            session.record(key, &bytes);
        }
        Ok(())
    }
}
