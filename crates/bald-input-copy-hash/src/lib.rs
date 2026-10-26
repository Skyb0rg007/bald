//! Preserve the input digest while sharing a large data copy's source traversal.
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, probe_hash};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod avx512;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod secret;
mod shape;

pub const MIN_COPY_BYTES: usize = 1 << 20;

#[derive(Clone, Default)]
pub enum Digest<'a> {
    #[default]
    Missing,
    Known(u64),
    /// A complete immutable raw view already checked against its recorded digest.
    VerifiedRaw(u64),
    Copy(Arc<Plan<'a>>),
}
impl<'a> Digest<'a> {
    pub fn new(data: &'a [u8], size: u64, racy: bool, known: Option<u64>, allowed: bool) -> Self {
        if let Some(hash) = known {
            return Self::Known(hash);
        }
        if allowed
            && (MIN_COPY_BYTES..=64 << 20).contains(&data.len())
            && (racy || data.len() >= 4 << 20)
            && size == data.len() as u64
            && let Some(plan) = Plan::new(data, racy)
        {
            return Self::Copy(Arc::new(plan));
        }
        if racy {
            Self::Known(probe_hash(data))
        } else {
            Self::Missing
        }
    }
    pub fn is_none(&self) -> bool {
        matches!(self, Self::Missing)
            || matches!(self, Self::Copy(p) if !p.required && p.digest.get().is_none())
    }
    pub fn verified_raw(&self) -> Option<u64> {
        if let Self::VerifiedRaw(hash) = self {
            Some(*hash)
        } else {
            None
        }
    }
    pub fn is_some(&self) -> bool {
        !self.is_none()
    }
    pub fn unwrap_or_else(&self, fallback: impl FnOnce() -> u64) -> u64 {
        match self {
            Self::Missing => fallback(),
            Self::Known(hash) | Self::VerifiedRaw(hash) => *hash,
            Self::Copy(plan) => match plan.digest.get() {
                Some(&hash) => hash,
                None if plan.required => UNKNOWN_CONTENT_HASH,
                None => fallback(),
            },
        }
    }
    pub fn plan(&self) -> Option<Arc<Plan<'a>>> {
        match self {
            Self::Missing | Self::Known(_) | Self::VerifiedRaw(_) => None,
            Self::Copy(plan) => Some(plan.clone()),
        }
    }
}

pub struct Plan<'a> {
    data: &'a [u8],
    body: Range<usize>,
    before: Vec<u8>,
    after: Vec<u8>,
    digest: OnceLock<u64>,
    required: bool,
    disabled: AtomicBool,
}
impl<'a> Plan<'a> {
    fn new(data: &'a [u8], required: bool) -> Option<Self> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let supported = std::is_x86_feature_detected!("avx512f");
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let supported = false;
        if !supported {
            return None;
        }
        let body = shape::body(data)?;
        // Settled medium inputs may retain their digest; avoid hashing their
        // unchanged bodies merely because a full replan copies them again.
        if !required && body.len() <= 4 << 20 {
            return None;
        }
        let plan = Self {
            before: data[..body.start].to_vec(),
            after: data[body.end..].to_vec(),
            data,
            body,
            digest: OnceLock::new(),
            required,
            disabled: AtomicBool::new(false),
        };
        // Confirm the captured metadata describes the same eligible body.
        (plan.metadata_intact()
            && shape::body(data) == Some(plan.body.clone())
            && plan.metadata_intact())
        .then_some(plan)
    }
    fn source(&self) -> &[u8] {
        &self.data[self.body.clone()]
    }
    fn metadata_intact(&self) -> bool {
        self.before == self.data[..self.body.start] && self.after == self.data[self.body.end..]
    }
    fn seal(&self) {
        self.disabled.store(true, Ordering::Relaxed);
        if self.required && self.digest.get().is_none() && self.metadata_intact() {
            let hash = probe_hash(self.data);
            if self.metadata_intact() {
                let _ = self.digest.set(hash);
            }
        }
    }
    fn copy(&self, source: &[u8], output: &mut [u8]) -> bool {
        if self.disabled.load(Ordering::Relaxed)
            || self.digest.get().is_some()
            || !std::ptr::eq(source, self.source())
            || output.len() != source.len()
        {
            return false;
        }
        if !self.metadata_intact() {
            output.copy_from_slice(source);
            return true;
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            // SAFETY: construction checked CPU/OS support and disjoint ELF
            // metadata; this exact source range leaves a 64-byte input suffix.
            // The routine peels the destination to aligned, bounded NT stores.
            let wide = unsafe { avx512::copy_hash(self.data, self.body.start, output) };
            if self.metadata_intact() {
                let hash = wide as u64 ^ (wide >> 64) as u64;
                let _ = self.digest.set(if hash == 0 { 1 } else { hash });
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        output.copy_from_slice(source);
        true
    }
}

pub struct Plans<'a>(Vec<Arc<Plan<'a>>>);
impl<'a> Plans<'a> {
    pub fn new(plans: impl Iterator<Item = Arc<Plan<'a>>>) -> Self {
        let mut plans: Vec<_> = plans.collect();
        plans.sort_unstable_by_key(|p| p.source().as_ptr() as usize);
        Self(plans)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn within(&self, data: &[u8]) -> bool {
        let start = data.as_ptr() as usize;
        let end = start + data.len();
        self.0.iter().any(|p| {
            let at = p.source().as_ptr() as usize;
            start <= at && at + p.source().len() <= end
        })
    }
    /// Seal required digests before alternate writers read any body;
    /// optional settled digests keep the caller's existing fallback policy.
    pub fn prepare(&self, sources: impl Iterator<Item = (usize, usize)>, fused: bool) {
        if self.0.is_empty() {
            return;
        }
        let sources: std::collections::BTreeSet<_> = if fused {
            sources.collect()
        } else {
            Default::default()
        };
        for plan in &self.0 {
            if !sources.contains(&(plan.source().as_ptr() as usize, plan.source().len())) {
                plan.seal();
            }
        }
    }
    pub fn copy(&self, source: &[u8], output: &mut [u8]) -> bool {
        let address = source.as_ptr() as usize;
        let start = self
            .0
            .partition_point(|p| (p.source().as_ptr() as usize) < address);
        let group = &self.0[start..];
        let Some(plan) = group
            .iter()
            .take_while(|p| p.source().as_ptr() as usize == address)
            .find(|p| std::ptr::eq(p.source(), source))
        else {
            return false;
        };
        if !plan.copy(source, output) {
            return false;
        }
        // Repeated logical occurrences can share one mapped input. Preserve
        // every note's digest without recopying the same body for each note.
        if let Some(&hash) = plan.digest.get() {
            for alias in group
                .iter()
                .take_while(|p| p.source().as_ptr() as usize == address)
            {
                if std::ptr::eq(alias.data, plan.data)
                    && alias.body == plan.body
                    && alias.metadata_intact()
                {
                    let _ = alias.digest.set(hash);
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests;
