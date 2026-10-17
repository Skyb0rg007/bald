//! Retain the independent content/target analysis of each code candidate.
use bald_macho_icf_types::RefinementTarget;
use bald_macho_ids::ObjectId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_relink_reuse::{Key, Session};
pub fn seed(
    session: Option<&Session>,
    object: &MachoObject<'_>,
    section: &MachoSection,
    oi: ObjectId,
    targets: &[RefinementTarget],
    build: impl FnOnce() -> u64,
) -> u64 {
    let Some(session) = session else {
        return build();
    };
    let mut key = Key::default();
    key.bytes(b"macho-icf-candidate-v1");
    key.word(section.size);
    key.bytes(object.section_bytes(section));
    for (relocation, target) in section.relocs.iter().zip(targets) {
        key.word(relocation.r_info as u64 & 0xff00_0000);
        key.word(relocation.r_address as u32 as u64);
        match target {
            RefinementTarget::Candidate(_, offset) => {
                key.word(0);
                key.word(*offset);
            }
            RefinementTarget::Local(section, offset) => {
                key.word(1);
                key.word(oi.index() as u64);
                key.word(section.index() as u64);
                key.word(*offset);
            }
            RefinementTarget::Name(name) => {
                key.word(2);
                key.word(name.index() as u64);
            }
            RefinementTarget::Slot(symbol) => {
                key.word(5);
                key.word(symbol.object().index() as u64);
                key.word(symbol.symbol().index() as u64);
            }
            RefinementTarget::Constant(value) => {
                key.word(3);
                key.word(*value);
            }
            RefinementTarget::Missing => {
                key.word(4);
            }
            RefinementTarget::Metadata(_) => {
                unreachable!("unwind is appended after code candidate analysis")
            }
        }
    }
    let key = key.finish();
    if let Some(bytes) = session.probe_plan("icf-candidates", key)
        && let Ok(word) = <[u8; 8]>::try_from(bytes.as_ref())
    {
        let seed = u64::from_le_bytes(word);
        session.accept_plan("icf-candidates", key, bytes);
        return seed;
    }
    let seed = build();
    session.record(key, &seed.to_le_bytes());
    seed
}
