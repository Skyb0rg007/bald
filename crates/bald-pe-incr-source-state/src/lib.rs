//! One publication session for independently proved PE binding frontiers.
#![forbid(unsafe_code)]
use bald_input_cache_state::CacheRead;
use bald_relink_reuse::Session;
use std::sync::Arc;
pub struct Pending {
    session: Arc<Session>,
    rows: Vec<([u8; 16], Vec<u8>)>,
}
impl Pending {
    pub fn new(session: Arc<Session>, rows: Vec<([u8; 16], Vec<u8>)>) -> Self {
        Self { session, rows }
    }
    pub fn session(&self) -> Arc<Session> {
        self.session.clone()
    }
    /// Read the current transaction's exact facts before their publication.
    pub fn retained(&self, key: [u8; 16]) -> Option<Arc<[u8]>> {
        self.rows
            .iter()
            .rev()
            .find(|(id, _)| *id == key)
            .map(|(_, bytes)| Arc::from(bytes.as_slice()))
            .or_else(|| self.session.retained(key))
    }
    pub fn push(&mut self, row: ([u8; 16], Vec<u8>)) {
        self.rows.push(row);
    }
    /// Reuse the absolute-provider session rather than letting a second save
    /// replace another component's newly staged dependency nodes.
    pub fn ensure(cache: CacheRead<'_>, slot: &mut Option<Self>) -> Option<Arc<Session>> {
        if let Some(pending) = slot {
            return Some(pending.session.clone());
        }
        let session = Session::open_proven(cache, "pe")?;
        *slot = Some(Self::new(session.clone(), Vec::new()));
        Some(session)
    }
    /// Only committed image and main-cache state may publish these source facts.
    pub fn record(&self) {
        for (key, bytes) in self.rows.iter().rev() {
            self.session.record(*key, bytes);
        }
        self.session.save();
    }
}
