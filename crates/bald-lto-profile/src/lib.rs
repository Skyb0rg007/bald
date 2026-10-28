//! Profile-dependent LTO cache identities, with driver-supplied input digests.
use anyhow::{Context, Result};
use bald_llvm_lto_types::Profiles;
use std::path::{Path, PathBuf};

pub fn fingerprint(
    profile: &Profiles,
    mut digest: impl FnMut(&Path) -> Result<[u8; 32]>,
) -> Result<[u8; 32]> {
    let mut key = vec![u8::from(profile.generate_cs)];
    for (path, input) in [
        (profile.sample.as_deref(), true),
        (profile.cs_profile.as_deref(), !profile.generate_cs),
    ] {
        if let Some(path) = path {
            let name = path.as_os_str().as_encoded_bytes();
            key.extend_from_slice(&(name.len() as u64).to_le_bytes());
            key.extend_from_slice(name);
            if input {
                key.extend_from_slice(&digest(path)?);
            }
        } else {
            key.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    Ok(bald_sha256::sha256(&key))
}

pub fn namespace(root: &Path, profile: &Profiles) -> Result<PathBuf> {
    let digest = match profile.fingerprint {
        Some(digest) => digest,
        None => fingerprint(profile, |path| {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading LTO profile {}", path.display()))?;
            Ok(bald_sha256::sha256(&bytes))
        })?,
    };
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(root.join(format!("bald-profile-{digest}")))
}
