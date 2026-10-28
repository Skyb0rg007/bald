//! Source and INCLUDE snapshots for replaying combined INSERT scripts.
#[derive(Default)]
pub struct InsertScripts {
    pub text: Vec<u8>,
    pub includes: Vec<Vec<u8>>,
}
