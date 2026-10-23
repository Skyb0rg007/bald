//! Link-owned tracing: retain parse diagnostics on failure, replay on success.
use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct Trace {
    state: Mutex<(Vec<String>, bool)>,
}
impl Trace {
    pub fn push(&self, line: String) {
        self.state.lock().unwrap().0.push(line);
    }
    pub fn replace(&self, lines: Vec<String>) {
        *self.state.lock().unwrap() = (lines, true);
    }
    pub fn replayed(&self) -> bool {
        self.state.lock().unwrap().1
    }
    pub fn flush(&self) {
        for line in std::mem::take(&mut self.state.lock().unwrap().0) {
            println!("{line}");
        }
    }
}
