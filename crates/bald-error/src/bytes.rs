//! Exact diagnostic payloads, used only while reporting a failed operation.
use crate::{Error, ErrorKind, categorize_anyhow};
use std::fmt;

#[derive(Debug)]
struct RawMessage(Vec<u8>);
impl fmt::Display for RawMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}
impl std::error::Error for RawMessage {}

/// Construct a diagnostic without decoding a user-supplied message operand.
#[cold]
pub fn message_bytes(kind: ErrorKind, prefix: &str, message: &[u8]) -> Error {
    let mut bytes = Vec::with_capacity(prefix.len() + message.len());
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.extend_from_slice(message);
    categorize_anyhow(kind, anyhow::Error::new(RawMessage(bytes)))
}

fn raw_in(source: &anyhow::Error) -> Option<&RawMessage> {
    source.chain().find_map(|cause| {
        if let Some(raw) = cause.downcast_ref::<RawMessage>() {
            Some(raw)
        } else if let Some(error) = cause.downcast_ref::<crate::Categorized>() {
            raw_in(&error.source)
        } else if let Some(error) = cause.downcast_ref::<Error>() {
            raw_in(&error.0)
        } else if let Some(diagnostic) = cause.downcast_ref::<crate::Diagnostic>() {
            diagnostic.source.as_ref().and_then(raw_in)
        } else {
            None
        }
    })
}

fn render(error: &(dyn std::error::Error + 'static), bytes: &mut Vec<u8>) {
    if let Some(raw) = error.downcast_ref::<RawMessage>() {
        bytes.extend_from_slice(&raw.0);
    } else if let Some(error) = error.downcast_ref::<crate::Categorized>() {
        render(error.source.as_ref(), bytes);
    } else if let Some(error) = error.downcast_ref::<Error>() {
        render(error.0.as_ref(), bytes);
    } else if let Some(diagnostic) = error.downcast_ref::<crate::Diagnostic>() {
        if let Some(source) = &diagnostic.source {
            render(source.as_ref(), bytes);
        } else {
            bytes.extend_from_slice(diagnostic.message.as_bytes());
        }
    } else {
        bytes.extend_from_slice(error.to_string().as_bytes());
        if let Some(source) = error.source() {
            bytes.extend_from_slice(b": ");
            render(source, bytes);
        }
    }
}

impl Error {
    /// Exact CLI text for byte diagnostics, preserving ordinary context text.
    /// Other errors keep the existing formatting path without allocating.
    #[cold]
    pub fn display_bytes(&self) -> Option<Vec<u8>> {
        raw_in(&self.0)?;
        let mut bytes = Vec::new();
        render(self.0.as_ref(), &mut bytes);
        Some(bytes)
    }
}
