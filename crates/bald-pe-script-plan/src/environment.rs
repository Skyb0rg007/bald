use anyhow::{Context, Result};
use rustc_hash::FxHashMap;
pub fn align(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|v| v & !(alignment - 1))
        .context("PE script alignment overflow")
}
pub struct Environment<'a> {
    pub dot: u64,
    pub values: &'a FxHashMap<&'a [u8], u64>,
}
impl<'a> Environment<'a> {
    pub fn new(dot: u64, values: &'a FxHashMap<&'a [u8], u64>) -> Self {
        Self { dot, values }
    }
}
impl bald_script_env::BaseEnv for Environment<'_> {
    fn dot(&self) -> u64 {
        self.dot
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        self.values.get(name).copied()
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        0x1000
    }
    fn common_page_size(&self) -> u64 {
        0x1000
    }
}
