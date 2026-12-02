use std::path::Path;

#[derive(Debug)]
struct Conflict;
impl std::fmt::Display for Conflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the input must be preserved")
    }
}
impl std::error::Error for Conflict {}

#[cold]
pub(crate) fn error(path: &Path, kind: &str) -> anyhow::Error {
    // A context preserves the marker even at boundaries that skip the outer
    // display frame when exposing their source chain.
    let error =
        anyhow::Error::new(Conflict).context(format!("BALD_CACHE namespace conflicts with {kind} {}", path.display()));
    bald_error_core::mark(bald_error_core::ErrorKind::InvalidInvocation, error).into_anyhow()
}

#[cold]
pub fn is(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<Conflict>() {
            return true;
        }
        match error.source() {
            Some(source) => error = source,
            None => return false,
        }
    }
}
