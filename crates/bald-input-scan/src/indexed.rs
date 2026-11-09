//! Compatibility APIs certify existing complete native summaries, never rehash.
use crate::MemberScan;
use bald_input_types::LazySym;
pub(super) fn matches(scan: &MemberScan<'_>, mut bytes: &[u8], count: usize) -> bool {
    let mut seen = 0;
    for symbol in scan.symbols {
        let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = *symbol else {
            continue;
        };
        let Some(prefix) = bytes.get(..name.len() + 1) else {
            return false;
        };
        if prefix.last() != Some(&0) || &prefix[..name.len()] != name {
            return false;
        }
        bytes = &bytes[prefix.len()..];
        seen += 1;
    }
    !scan.is_lto && seen == count && bytes.is_empty()
}
