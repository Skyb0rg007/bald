//! Link-owned tracing: retain parse diagnostics on failure, replay on success.
use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct Trace {
    state: Mutex<(Vec<String>, bool)>,
}
impl Trace {
    pub(crate) fn push(&self, line: String) {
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
            print_line(&line);
        }
    }
}

/// Report native input names as bytes at the output boundary.
pub fn print_line(line: &str) {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&bald_input_file_name::restore(line.as_bytes()));
    let _ = writeln!(stdout);
}
