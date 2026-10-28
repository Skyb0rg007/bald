//! Profile-dependent LTO cache identities, with driver-supplied input digests.
use anyhow::Result;
use bald_error::implementation::io_context_message;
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
            let bytes = std::fs::read(path).map_err(|error| {
                io_context_message(error, format!("reading LTO profile {}", path.display()))
            })?;
            Ok(bald_sha256::sha256(&bytes))
        })?,
    };
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(root.join(format!("bald-profile-{digest}")))
}

#[cfg(test)]
mod tests {
    use super::namespace;
    use bald_llvm_lto_types::Profiles;

    #[test]
    fn missing_profile_preserves_io_source_and_owned_context() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.prof");
        let profile = Profiles {
            sample: Some(path.clone()),
            ..Profiles::default()
        };
        let error = namespace(directory.path(), &profile).unwrap_err();
        assert_eq!(error.chain().count(), 2);
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            error.downcast_ref::<String>(),
            Some(&format!("reading LTO profile {}", path.display()))
        );
    }
}
