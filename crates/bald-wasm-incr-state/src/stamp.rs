use bald_input_name::MetadataIdentity;

/// An output as a link left it: its identity, and its ctime, which an
/// in-place edit moves even when it puts the mtime back (zero on Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputStamp {
    pub identity: MetadataIdentity,
    pub ctime_ns: u64,
}

impl OutputStamp {
    pub fn of(metadata: &std::fs::Metadata, identity: MetadataIdentity) -> Self {
        Self {
            identity,
            ctime_ns: bald_input_name::change_time_ns(metadata),
        }
    }

    pub fn words(self) -> [u64; 5] {
        let MetadataIdentity {
            size,
            mtime_ns,
            inode,
            device,
        } = self.identity;
        [size, mtime_ns, inode, device, self.ctime_ns]
    }

    pub fn from_words([size, mtime_ns, inode, device, ctime_ns]: [u64; 5]) -> Self {
        Self {
            identity: MetadataIdentity {
                size,
                mtime_ns,
                inode,
                device,
            },
            ctime_ns,
        }
    }
}
