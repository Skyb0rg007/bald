//! Most unused archive members define one name. Keep that filter inline so
//! decoding and saving a patch snapshot does not allocate once per member.
#[derive(Clone, Default)]
pub enum Providers {
    #[default]
    Empty,
    One(u64),
    Many(Vec<u64>),
}

impl Providers {
    pub fn as_slice(&self) -> &[u64] {
        match self {
            Self::Empty => &[],
            Self::One(key) => std::slice::from_ref(key),
            Self::Many(keys) => keys,
        }
    }

    pub fn push(&mut self, key: u64) {
        match self {
            Self::Empty => *self = Self::One(key),
            Self::One(old) if *old == key => {}
            Self::One(old) => *self = Self::Many(vec![*old, key]),
            Self::Many(keys) => keys.push(key),
        }
    }

    pub(crate) fn finish(&mut self) {
        if let Self::Many(keys) = self {
            keys.sort_unstable();
            keys.dedup();
        }
    }
}
