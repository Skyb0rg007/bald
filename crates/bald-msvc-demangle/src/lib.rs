//! Pure Rust demangling of Microsoft C++ decorated symbols.

/// A reusable demangler that appends results to a caller-owned buffer.
///
/// Instances retain scratch capacity across calls and have no shared mutable
/// state. Use one instance when demangling many symbols.
#[derive(Default)]
pub struct Demangler {
    state: bald_msvc_reader::State,
}
impl Demangler {
    /// A demangler that has allocated nothing yet. Each call clears and reuses
    /// its scratch buffers, which keep the capacity the largest name so far
    /// needed, so reusing one across names avoids reallocating.
    pub fn new() -> Self {
        Self::default()
    }
    /// Append a demangled symbol. On failure `out` is left unchanged.
    pub fn demangle(&mut self, name: &[u8], out: &mut Vec<u8>) -> bool {
        if let Some(text) = self.state.parse(name) {
            out.extend_from_slice(text.as_bytes());
            true
        } else {
            false
        }
    }
}

/// Return the LLVM-style spelling of a Microsoft C++ decorated symbol.
///
/// Returns `None` for unrecognized encodings or inputs exceeding the parser's
/// resource limits. For batches, reuse a [`Demangler`] to retain scratch capacity.
pub fn demangle(name: &[u8]) -> Option<String> {
    let mut state = bald_msvc_reader::State::default();
    state.parse(name).map(str::to_owned)
}
