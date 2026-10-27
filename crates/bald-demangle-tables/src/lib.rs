//! Build-time ASCII pools for immutable, relocation-free demangler tables.
use std::collections::BTreeMap;
#[derive(Default)]
pub struct Names {
    text: String,
    spans: BTreeMap<String, (u16, u16)>,
}
impl Names {
    pub fn intern(&mut self, text: &str) -> (u16, u16) {
        assert!(text.is_ascii(), "ABI spelling must be ASCII");
        if let Some(&span) = self.spans.get(text) {
            return span;
        }
        let span = (
            u16::try_from(self.text.len()).expect("name pool exceeds u16"),
            u16::try_from(text.len()).expect("name length exceeds u16"),
        );
        self.text.push_str(text);
        self.spans.insert(text.to_owned(), span);
        span
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}
