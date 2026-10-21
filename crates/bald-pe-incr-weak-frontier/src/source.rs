//! Fixed-width source coordinates. Public lookup strength remains independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Absolute(u32),
    Section { section: u128, offset: u32 },
    Undefined,
}
impl Source {
    pub fn zero(self) -> bool {
        matches!(self, Self::Absolute(0))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub owner: u32,
    pub symbol: u32,
    pub target: u32,
    pub fallback: u128,
    pub public: bool,
    pub source: Source,
}
impl Candidate {
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = b"PWEAK001".to_vec();
        bytes.extend_from_slice(&self.owner.to_le_bytes());
        bytes.extend_from_slice(&self.symbol.to_le_bytes());
        bytes.extend_from_slice(&self.target.to_le_bytes());
        bytes.extend_from_slice(&self.fallback.to_le_bytes());
        bytes.push(u8::from(self.public));
        let (kind, value, section) = match self.source {
            Source::Absolute(value) => (0, value, 0),
            Source::Section { section, offset } => (1, offset, section),
            Source::Undefined => (2, 0, 0),
        };
        bytes.push(kind);
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes.extend_from_slice(&section.to_le_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 58 || bytes.get(..8)? != b"PWEAK001" {
            return None;
        }
        let word = |at| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let public = match bytes[36] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let value = word(38)?;
        let section = u128::from_le_bytes(bytes[42..58].try_into().ok()?);
        let source = match bytes[37] {
            0 if section == 0 => Source::Absolute(value),
            1 => Source::Section {
                section,
                offset: value,
            },
            2 if section == 0 && value == 0 => Source::Undefined,
            _ => return None,
        };
        Some(Self {
            owner: word(8)?,
            symbol: word(12)?,
            target: word(16)?,
            fallback: u128::from_le_bytes(bytes[20..36].try_into().ok()?),
            public,
            source,
        })
    }
}
