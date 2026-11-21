//! The command a cache was recorded for, decoded from its two header hashes.
//!
//! On disk each hash is a `u64` where zero means "absent". Writers keep that
//! encoding; readers decode it once here instead of testing for zero.
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordedCommand {
    /// Neither hash: the link vetoed the null path, or the cache was disowned.
    Unrecorded,
    /// Only the strict hash: the command must match exactly (a compact null
    /// proof, or a cache whose rename commit has not finished).
    Strict(NonZeroU64),
    /// Both hashes: the command may also match with direct inputs renamed.
    Renamable { strict: NonZeroU64, rename: NonZeroU64 },
    /// A rename hash without a strict one. No writer produces it.
    RenameOnly(NonZeroU64),
}

impl RecordedCommand {
    pub(crate) fn decode(args_hash: u64, rename_args_hash: u64) -> Self {
        match (NonZeroU64::new(args_hash), NonZeroU64::new(rename_args_hash)) {
            (None, None) => Self::Unrecorded,
            (Some(strict), None) => Self::Strict(strict),
            (Some(strict), Some(rename)) => Self::Renamable { strict, rename },
            (None, Some(rename)) => Self::RenameOnly(rename),
        }
    }

    /// The strict command hash, when one was recorded.
    pub fn strict(self) -> Option<u64> {
        match self {
            Self::Strict(strict) | Self::Renamable { strict, .. } => Some(strict.get()),
            Self::Unrecorded | Self::RenameOnly(_) => None,
        }
    }

    /// The rename-tolerant command hash, when one was recorded.
    pub fn rename(self) -> Option<u64> {
        match self {
            Self::Renamable { rename, .. } | Self::RenameOnly(rename) => Some(rename.get()),
            Self::Unrecorded | Self::Strict(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RecordedCommand;

    #[test]
    fn zero_hashes_decode_as_absent() {
        assert_eq!(RecordedCommand::decode(0, 0), RecordedCommand::Unrecorded);
        assert_eq!(RecordedCommand::decode(7, 0).strict(), Some(7));
        assert_eq!(RecordedCommand::decode(7, 0).rename(), None);
        assert_eq!(RecordedCommand::decode(7, 9).rename(), Some(9));
        assert_eq!(RecordedCommand::decode(0, 9).strict(), None);
        assert_eq!(RecordedCommand::decode(0, 9).rename(), Some(9));
    }
}
