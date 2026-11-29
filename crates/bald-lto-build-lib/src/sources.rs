use std::path::Path;

pub const SOURCES: [(&str, &str); 6] = bald_llvm_lto_adapter_sources::SOURCES;

/// Pair release helpers with the exact adapter sources of the running Bald.
pub fn fingerprint() -> String {
    let mut bytes = Vec::new();
    for (name, text) in SOURCES {
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
    }
    bald_sha256::sha256(&bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn write(directory: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    for (name, text) in SOURCES {
        std::fs::write(directory.join(name), text)?;
    }
    Ok(())
}
