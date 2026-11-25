//! A movable binding may request targeted replay before declining the patch.
use bald_relink_reason::Decline;

pub struct Refusal {
    pub reason: Decline,
    /// The movable bindings whose users a replay must add, all at once: one
    /// retry per binding would repeat the whole patch for each of them.
    pub bindings: Vec<u128>,
}
impl Refusal {
    pub(crate) fn bindings(keys: Vec<u128>, detail: String) -> Self {
        Self { reason: Decline::proof(detail), bindings: keys }
    }
}
impl From<Decline> for Refusal {
    fn from(reason: Decline) -> Self {
        Self { reason, bindings: Vec::new() }
    }
}
impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Decline::from(reason).into()
    }
}
impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Decline::from(reason).into()
    }
}
