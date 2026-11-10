//! Bind cache proofs to the namespace in which opened inputs were validated.
use bald_cache_metadata_types::ArgumentIdentity;
use bald_input_cache_format::Loaded;
use bald_relink_args::hash_bytes;
use std::path::Path;

/// Cache files may be copied without changing argv, input bytes or timestamps.
/// The effective parent and basename must therefore join every proof identity.
/// Failure disables caching; it must never authorize an unbound reuse proof.
pub fn bind(path: &Path, arguments: ArgumentIdentity) -> Option<ArgumentIdentity> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name()?.as_encoded_bytes();
    let mut namespace = 0xCBF2_9CE4_8422_2325;
    // Output proofs from before the audit repairs describe different linker
    // semantics. Pure input tables remain reusable after a guarded full link.
    hash_bytes(&mut namespace, b"bald-cache-namespace-v3\0");
    #[cfg(unix)]
    {
        let (metadata, identity) = crate::stat_path(parent)?;
        if !metadata.is_dir() || identity.inode == 0 {
            return None;
        }
        hash_bytes(&mut namespace, &identity.device.to_le_bytes());
        hash_bytes(&mut namespace, &identity.inode.to_le_bytes());
    }
    #[cfg(not(unix))]
    {
        // Directory handles need platform-specific open flags on Windows.
        // Canonicalization also follows parent junctions and symlinks.
        let parent = std::fs::canonicalize(parent).ok()?;
        hash_bytes(&mut namespace, parent.as_os_str().as_encoded_bytes());
        hash_bytes(&mut namespace, &[0]);
    }
    hash_bytes(&mut namespace, name);
    let bind_key = |mut key| {
        hash_bytes(&mut key, &namespace.to_le_bytes());
        key.max(1) // Zero remains the on-disk disabled sentinel.
    };
    Some(ArgumentIdentity::new(
        bind_key(arguments.args_hash()),
        bind_key(arguments.rename_args_hash()),
        if arguments.churn_args_hash() == 0 { 0 } else { bind_key(arguments.churn_args_hash()) },
    ))
}

/// Snapshots bypass guarded opens. A changed namespace must instead open every
/// file, including searched archives, external thin members and symlink targets.
pub fn snapshots_allowed(loaded: &Loaded<'_>, arguments: ArgumentIdentity) -> bool {
    loaded.index.len() >= 64
        && (loaded.args_hash == arguments.args_hash()
            || (arguments.rename_args_hash() != 0 && loaded.rename_args_hash == arguments.rename_args_hash()))
}
