//! Cache session configuration and invocation-local fast completion.
use bald_cache_metadata_types::ArgumentIdentity;
use bald_input_cache_format::Loaded;
use bald_input_name::NameHashKeys;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

pub struct Recovery {
    pub path: PathBuf,
    pub arguments: ArgumentIdentity,
    pub work: u64,
    pub lazy: bool,
}

/// Invocation-local completed fast path; never an input/output reuse proof.
#[derive(Default)]
pub struct FastCompletion {
    kind: AtomicU8,
}
impl FastCompletion {
    #[inline]
    pub fn mark_fast(&self) {
        self.kind.store(1, Ordering::Relaxed);
    }
    #[inline]
    pub fn mark_null(&self) {
        self.kind.store(2, Ordering::Relaxed);
    }
    #[inline]
    pub fn is_fast(&self) -> bool {
        self.kind.load(Ordering::Relaxed) != 0
    }
    #[inline]
    pub fn is_null(&self) -> bool {
        self.kind.load(Ordering::Relaxed) == 2
    }
}

pub struct Configuration<'a> {
    path: PathBuf,
    arguments: ArgumentIdentity,
    loaded: Option<Loaded<'a>>,
    recovery: Option<Box<Recovery>>,
    recovering: AtomicBool,
    capture: std::sync::OnceLock<bald_relink_lazy_layout::Capture<'a>>,
    pub output_path: PathBuf,
    pub name_hash_keys: &'a NameHashKeys,
    pub incremental: bool,
    pub probe_digests: bald_input_probe_digests::Digests,
    pub chroot: Option<PathBuf>,
}
impl<'a> Configuration<'a> {
    pub fn new(
        path: PathBuf,
        output_path: PathBuf,
        name_hash_keys: &'a NameHashKeys,
        loaded: Option<Loaded<'a>>,
        arguments: ArgumentIdentity,
        incremental: bool,
    ) -> Self {
        Self {
            path,
            output_path,
            name_hash_keys,
            loaded,
            arguments,
            incremental,
            chroot: None,
            probe_digests: Default::default(),
            recovery: None,
            recovering: AtomicBool::new(false),
            capture: std::sync::OnceLock::new(),
        }
    }
    pub fn enable_capture(&self) {
        self.capture.get_or_init(Default::default);
    }
    pub fn capture(&self) -> Option<&bald_relink_lazy_layout::Capture<'a>> {
        self.capture.get()
    }
    pub fn set_recovery(&mut self, recovery: Recovery) {
        self.recovery = Some(Box::new(recovery));
    }
    pub fn recovery(&self) -> Option<&Recovery> {
        self.recovery.as_deref()
    }
    /// Switch before full input expansion. The compact image has no parse
    /// tables to retain; the complete recording belongs to the primary namespace.
    pub fn recover(&self) {
        if self.recovery.is_some() {
            self.recovering.store(true, Ordering::Release);
        }
    }
    #[inline]
    fn active_recovery(&self) -> Option<&Recovery> {
        self.recovery
            .as_deref()
            .filter(|_| self.recovering.load(Ordering::Acquire))
    }
    #[inline]
    pub fn path(&self) -> &Path {
        self.active_recovery().map_or(&self.path, |r| &r.path)
    }
    #[inline]
    pub fn arguments(&self) -> ArgumentIdentity {
        self.active_recovery()
            .map_or(self.arguments, |r| r.arguments)
    }
    #[inline]
    pub fn loaded(&self) -> Option<&Loaded<'a>> {
        if self.active_recovery().is_some() {
            None
        } else {
            self.loaded.as_ref()
        }
    }
}
