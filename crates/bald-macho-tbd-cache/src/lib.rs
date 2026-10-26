//! Content-addressed raw TAPI parse results; binding/search policy stays live.
#![forbid(unsafe_code)]
pub mod resolved;
mod wire;
use bald_cache_codec::{write_blob, write_u64};
use bald_input_load::InputContext;
use bald_macho_dylib::MachoDylib;
use std::path::{Path, PathBuf};

const MAX: usize = 16 << 20;

fn raw(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    metadata: bool,
) -> bald_error::Result<MachoDylib> {
    if metadata {
        bald_macho_dylib::parse_tbd_metadata_bytes(path, data, arch)
    } else {
        bald_macho_dylib::parse_tbd_bytes(path, data, arch, &|_| true)
    }
}

fn key(data: &[u8], arch: Option<&str>, metadata: bool) -> [u8; 32] {
    let mut bytes = Vec::from(*b"BTBDKEY1");
    bytes.extend_from_slice(&bald_sha256::sha256(data));
    write_u64(&mut bytes, u64::from(metadata));
    write_u64(&mut bytes, u64::from(arch.is_some()));
    write_blob(&mut bytes, arch.unwrap_or("").as_bytes());
    bald_sha256::sha256(&bytes)
}

fn path(cache: &Path, key: &[u8; 32]) -> PathBuf {
    use std::fmt::Write as _;
    let mut suffix = String::from(".macho-tbd-");
    for byte in key {
        write!(suffix, "{byte:02x}").expect("string write");
    }
    let mut path = cache.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

/// A hit still parses the current bytes' identity. Callers apply directives,
/// re-export resolution, ownership and symbol selection to the returned row.
pub fn parse(
    context: &InputContext<'_>,
    path_in: &Path,
    data: &[u8],
    arch: Option<&str>,
    metadata: bool,
) -> bald_error::Result<MachoDylib> {
    let cache = context.cache_read().cache_path();
    let identity = if cache.is_some() && (64 << 10..=4 << 20).contains(&data.len()) {
        bald_input_cache_format::exe_identity()
    } else {
        0
    };
    let Some(cache) = cache.filter(|_| identity != 0) else {
        return raw(path_in, data, arch, metadata);
    };
    // A cached row must name exactly the bytes its parser saw, including
    // when an input mapping is rewritten while this invocation is reading it.
    let stable = data.to_vec();
    let key = key(&stable, arch, metadata);
    let cache = path(cache, &key);
    if let Some(bytes) = bald_output_retain::side::read_bounded(&cache, MAX)
        && let Some(dylib) = wire::decode(&bytes, identity, &key)
    {
        return Ok(dylib);
    }
    let parsed = raw(path_in, &stable, arch, metadata)?;
    let bytes = wire::encode(&parsed, identity, &key);
    if bytes.len() <= MAX {
        context.defer(move |_| {
            let _ = bald_atomic_write::replace(&cache, &bytes);
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests;
