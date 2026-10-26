//! Dependency-keyed DWARF index planning and serialization.
use bald_output_gdb_index::Index;
use bald_output_gdb_inputs::InputPubs;
use bald_output_gdb_units::DebugSections;
use bald_relink_reuse::{Key, Session};
use std::sync::Arc;
pub enum Payload<'a> {
    /// Transient DIE-discovered names cannot outlive their owning supplement.
    Owned(Vec<u8>),
    Fresh(Index<'a>),
    Record(Index<'a>, Arc<Session>, [u8; 16], bool),
    Retained(Arc<[u8]>, Arc<Session>, bool),
}
impl Payload<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.len(),
            Self::Fresh(index) | Self::Record(index, ..) => index.len(),
            Self::Retained(bytes, ..) => bytes.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn write(self, output: &mut [u8]) {
        match self {
            Self::Owned(bytes) => output.copy_from_slice(&bytes),
            Self::Fresh(index) => index.write(output),
            Self::Record(index, session, key, stats) => {
                index.write(output);
                session.record(key, output);
                session.save();
                if stats {
                    session.report_plans();
                }
            }
            Self::Retained(bytes, session, stats) => {
                output.copy_from_slice(&bytes);
                session.save();
                if stats {
                    session.report_plans();
                }
            }
        }
    }
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Owned(bytes) => bytes,
            other => {
                let mut output = vec![0; other.len()];
                other.write(&mut output);
                output
            }
        }
    }
}
pub fn prepare<'a>(
    sections: &DebugSections<'a>,
    pubs: Option<&InputPubs<'a>>,
    hint: &(dyn Fn(usize) + Sync),
    reuse: Option<(Arc<Session>, bool)>,
) -> anyhow::Result<Option<Payload<'a>>> {
    let Some((session, stats)) = reuse else {
        return Ok(bald_output_gdb_index::prepare(sections, pubs, hint)?.map(Payload::Fresh));
    };
    let mut key = Key::default();
    key.bytes(b"gdb-index-v2");
    key.bytes(format!("{:?}", sections.endian).as_bytes());
    key.word(u64::from(sections.zero_is_mapped));
    for bytes in [
        sections.info,
        sections.abbrev,
        sections.ranges,
        sections.rnglists,
        sections.addr,
        sections.types,
        sections.pubnames,
        sections.pubtypes,
    ] {
        key.bytes(bytes);
    }
    key.word(u64::from(pubs.is_some()));
    if let Some(pubs) = pubs {
        for units in [&pubs.names, &pubs.types] {
            key.word(units.len() as u64);
            for unit in units {
                key.word(unit.unit_offset);
                key.bytes(unit.bytes);
            }
        }
    }
    let key = key.finish();
    if let Some(bytes) = session.probe_plan("debug-index", key) {
        hint(bytes.len());
        session.accept_plan("debug-index", key, bytes.clone());
        return Ok(Some(Payload::Retained(bytes, session, stats)));
    }
    Ok(
        bald_output_gdb_index::prepare_reusing(sections, pubs, hint, Some(&session))?
            .map(|index| Payload::Record(index, session, key, stats)),
    )
}
