//! Output facts published once by write tasks and captured together at teardown.
use bald_cache_metadata_types::{BuildIdRecord, CacheInvariantError, OutputMetadataKind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputSymbolTables {
    symtab_offset: Option<u64>,
    dynsym_offset: Option<u64>,
}

/// Output facts captured together when cache recording enters its finished
/// phase. Individual fields remain optional because stripped output, static
/// output, and links without a build ID are all valid states.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputMetadataSnapshot {
    build_id: Option<BuildIdRecord>,
    symbol_tables: OutputSymbolTables,
    text_slots: bool,
}

impl OutputMetadataSnapshot {
    pub fn build_id(self) -> Option<BuildIdRecord> {
        self.build_id
    }

    pub fn symbol_tables(self) -> OutputSymbolTables {
        self.symbol_tables
    }

    /// Whether the link gave each `.text` section an `--incremental` slot.
    pub fn text_slots(self) -> bool {
        self.text_slots
    }
}

impl OutputSymbolTables {
    pub fn symtab_offset(self) -> Option<u64> {
        self.symtab_offset
    }

    pub fn dynsym_offset(self) -> Option<u64> {
        self.dynsym_offset
    }
}

/// Output facts published by independent write tasks. They share one small
/// state object so teardown takes one coherent post-write snapshot instead
/// of consulting independently initialized cells.
#[derive(Default)]
pub struct OutputMetadata {
    state: Mutex<OutputMetadataSnapshot>,
}

impl OutputMetadata {
    /// Publish one output fact; `set` returns whether it was already set.
    fn publish(
        &self,
        finished: &AtomicBool,
        kind: OutputMetadataKind,
        set: impl FnOnce(&mut OutputMetadataSnapshot) -> bool,
    ) -> Result<(), CacheInvariantError> {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_recording(finished)?;
        if set(&mut state) {
            return Err(CacheInvariantError::DuplicateOutputMetadata(kind));
        }
        Ok(())
    }

    pub fn record_build_id(&self, finished: &AtomicBool, record: BuildIdRecord) -> Result<(), CacheInvariantError> {
        self.publish(finished, OutputMetadataKind::BuildId, |state| state.build_id.replace(record).is_some())
    }

    pub fn record_symtab(&self, finished: &AtomicBool, offset: u64) -> Result<(), CacheInvariantError> {
        self.publish(finished, OutputMetadataKind::SymbolTable, |state| {
            state.symbol_tables.symtab_offset.replace(offset).is_some()
        })
    }

    pub fn record_dynsym(&self, finished: &AtomicBool, offset: u64) -> Result<(), CacheInvariantError> {
        self.publish(finished, OutputMetadataKind::DynamicSymbolTable, |state| {
            state.symbol_tables.dynsym_offset.replace(offset).is_some()
        })
    }

    /// The link gave each `.text` section a slot to grow in. Unsaid, a patch
    /// takes the image to have none and keeps every section's size.
    pub fn record_text_slots(&self) {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).text_slots = true;
    }

    pub fn snapshot(&self) -> OutputMetadataSnapshot {
        *self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[inline]
pub fn ensure_recording(finished: &AtomicBool) -> Result<(), CacheInvariantError> {
    if finished.load(Ordering::Acquire) { Err(CacheInvariantError::RecordingAlreadyFinished) } else { Ok(()) }
}

#[cfg(test)]
mod tests;
