//! Command-line roots refer through linker-created alias chains.
use rustc_hash::{FxHashMap, FxHashSet};

type Aliases<'a> = FxHashMap<&'a str, &'a str>;
fn target<'a>(mut name: &'a str, aliases: &Aliases<'a>) -> &'a str {
    // A successful full link already rejected cycles. Keep this bounded even
    // if a damaged cache somehow reaches the patch with an invalid chain.
    for _ in 0..aliases.len() {
        match aliases.get(name) {
            Some(&real) => name = real,
            None => break,
        }
    }
    name
}
pub(crate) struct Roots<'a> {
    aliases: Aliases<'a>,
    required: FxHashSet<&'a str>,
}
impl<'a> Roots<'a> {
    pub(crate) fn new(aliases: &'a [(String, String)], names: &[&'a str]) -> Self {
        let aliases: Aliases<'a> = aliases.iter().map(|(real, alias)| (alias.as_str(), real.as_str())).collect();
        let required = names.iter().map(|&name| target(name, &aliases)).collect();
        Self { aliases, required }
    }
    pub(crate) fn target<'b>(&'b self, name: &'b str) -> &'b str {
        target(name, &self.aliases)
    }
    pub(crate) fn requires(&self, name: &str) -> bool {
        self.required.contains(name)
    }
    pub(crate) fn required(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.required.iter().copied()
    }
}
