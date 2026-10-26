//! A precise source generation can reuse SDK rows without hashing payloads.
use bald_cache_codec::write_u64;
use bald_input_load::InputContext;
use bald_input_name::{
    MetadataIdentity, change_time_ns, metadata_identity, note_time, timestamp_tick,
};
use std::fs::File;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    identity: MetadataIdentity,
    change: u64,
}

impl Stamp {
    fn read(
        context: &InputContext<'_>,
        path: &Path,
    ) -> Option<(Self, bald_input_name::NoteTime, File)> {
        // Keep the existing content proof on coarse clocks and other hosts.
        if !cfg!(target_os = "macos") {
            return None;
        }
        let file = File::open(context.resolve(path)).ok()?;
        let metadata = file.metadata().ok()?;
        let change = change_time_ns(&metadata);
        if !metadata.is_file()
            || change == 0
            || !timestamp_tick(Duration::from_nanos(change)).is_zero()
        {
            return None;
        }
        Some((
            Self {
                identity: metadata_identity(&metadata),
                change,
            },
            note_time(&metadata),
            file,
        ))
    }

    pub(super) fn capture(context: &InputContext<'_>, path: &Path, data: &[u8]) -> Option<Self> {
        let (stamp, time, file) = Self::read(context, path)?;
        // Remote/user-space filesystems can expose bytes before their source
        // times settle. Keep their existing content-addressed proof.
        if bald_input_cache_io::mtime_moves_at_writeback(&file) {
            return None;
        }
        // Bind the precise path observation to the generation actually opened
        // by the loader, including its bytes' mapping and logical source size.
        context
            .cache_read()
            .with_recorded_inputs(|notes| {
                notes.iter().rev().any(|n| {
                    Some(n.path.as_str()) == path.to_str()
                        && n.time == time
                        && n.size == stamp.identity.size
                        && n.size == data.len() as u64
                        && n.data.as_ptr() == data.as_ptr()
                        && n.data.len() == data.len()
                })
            })
            .then_some(stamp)
    }

    pub(super) fn matches(self, context: &InputContext<'_>, path: &Path) -> bool {
        Self::read(context, path).is_some_and(|(now, _, _)| now == self)
    }

    pub(super) fn key(self, bytes: &mut Vec<u8>) {
        for value in [
            self.identity.size,
            self.identity.mtime_ns,
            self.identity.inode,
            self.identity.device,
            self.change,
        ] {
            write_u64(bytes, value);
        }
    }
}
