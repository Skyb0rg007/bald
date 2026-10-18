//! Conditional landing-pad edits retain their pre-transformation bytes.
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    X64,
    Arm64,
}
impl Kind {
    pub const fn pad(self) -> [u8; 4] {
        match self {
            Self::X64 => [0xf3, 0x0f, 0x1e, 0xfa],
            Self::Arm64 => [0x5f, 0x24, 0x03, 0xd5],
        }
    }
    pub const fn nop(self) -> [u8; 4] {
        match self {
            Self::X64 => [0x0f, 0x1f, 0x40, 0],
            Self::Arm64 => [0x1f, 0x20, 0x03, 0xd5],
        }
    }
}
pub struct LandingPads {
    /// Output coordinates; false means the source no longer contains a full pad.
    pub sites: Vec<(u64, bool)>,
    pub kind: Kind,
    pub observed: OnceLock<Vec<[u8; 4]>>,
}
impl LandingPads {
    /// Observe every group before any group transforms its overlapping aliases.
    pub fn observe(&self, image: &[u8]) -> Option<()> {
        if self.observed.get().is_some() {
            return None;
        }
        let mut observed = Vec::with_capacity(self.sites.len());
        for &(offset, _) in &self.sites {
            let at = usize::try_from(offset).ok()?;
            observed.push(image.get(at..at.checked_add(4)?)?.try_into().ok()?);
        }
        self.observed.set(observed).ok()
    }
    /// The caller validates code ownership and stages the image first.
    pub fn apply_observed(&self, image: &mut [u8]) -> Option<()> {
        let observed = self.observed.get()?;
        if observed.len() != self.sites.len() {
            return None;
        }
        for (&(offset, enabled), raw) in self.sites.iter().zip(observed) {
            if enabled && *raw == self.kind.pad() {
                let at = usize::try_from(offset).ok()?;
                image
                    .get_mut(at..at.checked_add(4)?)?
                    .copy_from_slice(&self.kind.nop());
            }
        }
        Some(())
    }
    pub fn apply(&self, image: &mut [u8]) -> Option<()> {
        self.observe(image)?;
        self.apply_observed(image)
    }
}
