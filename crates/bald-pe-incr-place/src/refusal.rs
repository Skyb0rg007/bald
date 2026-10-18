//! A movable binding may request targeted replay before declining the patch.
use bald_relink_reason::Decline;

pub struct Refusal {
    pub reason: Decline,
    pub binding: Option<u128>,
}
impl Refusal {
    pub fn binding(key: u128, detail: String) -> Self {
        Self {
            reason: Decline::proof(detail),
            binding: Some(key),
        }
    }
}
impl From<Decline> for Refusal {
    fn from(reason: Decline) -> Self {
        Self {
            reason,
            binding: None,
        }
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
