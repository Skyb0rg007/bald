use bald_input_load::InputContext;
use bald_output_side::{read_bounded, save_bytes};
use std::path::{Path, PathBuf};
fn named_path(cache: bald_input_cache_state::CacheRead<'_>, suffix: &str) -> Option<PathBuf> {
    Some(bald_input_cache_io::side_file(cache.cache_path()?, suffix))
}

fn hot_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-hot")
}

fn reserve_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-reserve")
}

/// How much more room than its default each output section's reserve gets
/// (`<cache>.pe-reserve`, a section name and a factor per line): a reserve
/// that ran out gets twice as much at the next full link, up to 16 times.
pub fn reserve_scales(context: &InputContext<'_>) -> Vec<(Vec<u8>, u32)> {
    reserve_path(context.cache_read())
        .and_then(|path| read_bounded(&path, 1 << 16))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| parse_scales(&text))
        .unwrap_or_default()
}

fn parse_scales(text: &str) -> Vec<(Vec<u8>, u32)> {
    text.lines()
        .filter_map(|line| {
            let (name, scale) = line.rsplit_once(' ')?;
            let scale = scale.parse::<u32>().ok()?;
            (1..=16).contains(&scale).then(|| (name.as_bytes().to_vec(), scale))
        })
        .collect()
}

/// Double the reserve the next full link leaves in output section `name`.
pub fn grow_reserve(context: &InputContext<'_>, name: &[u8]) {
    let Some(path) = reserve_path(context.cache_read()) else {
        return;
    };
    let mut scales = reserve_scales(context);
    match scales.iter_mut().find(|(n, _)| n == name) {
        Some((_, scale)) => *scale = scale.saturating_mul(2).min(16),
        None => scales.push((name.to_vec(), 2)),
    }
    let text: String = scales.iter().map(|(n, s)| format!("{} {s}\n", String::from_utf8_lossy(n))).collect();
    let _ = save_bytes(&path, text.as_bytes());
}

/// At most this many archive members keep patch records between links.
const HOT_LIMIT: usize = 512;

/// The objects a full incremental link records in detail beyond its loose
/// inputs: archive members that recent patches found changed, newest first.
pub fn hot_objects(context: &InputContext<'_>) -> rustc_hash::FxHashSet<String> {
    hot_path(context.cache_read())
        .and_then(|path| read_bounded(&path, 1 << 20))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Put `names` at the front of the hot list, so the full link that follows
/// a missed patch records them and their next edit can patch.
pub fn mark_hot(context: &InputContext<'_>, names: &[String]) {
    let Some(path) = hot_path(context.cache_read()) else {
        return;
    };
    let old = read_bounded(&path, 1 << 20).and_then(|bytes| String::from_utf8(bytes).ok()).unwrap_or_default();
    let mut seen = rustc_hash::FxHashSet::default();
    let mut text = String::new();
    for name in names.iter().map(String::as_str).chain(old.lines()) {
        if seen.len() < HOT_LIMIT && !name.contains('\n') && seen.insert(name) {
            text.push_str(name);
            text.push('\n');
        }
    }
    let _ = save_bytes(&path, text.as_bytes());
}

pub fn patch_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-patch")
}
/// The largest re-placing state and in-place snapshot a patch reads. A
/// full link writes neither when bigger: a stale one goes instead, since
/// no patch could use it.
pub const STATE_LIMIT: usize = 1 << 30;
const SNAPSHOT_LIMIT: usize = 128 << 20;

/// Save `bytes` at `path` if a patch could read them back, else drop any
/// older copy.
fn save_within(path: &Path, bytes: &[u8], limit: usize) {
    if bytes.len() > limit {
        let _ = std::fs::remove_file(path);
    } else {
        let _ = save_bytes(path, bytes);
    }
}

/// Where the re-placing patch's state (`bald_pe_incr_state`) is kept.
pub fn state_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-incr")
}

/// Where the checksum of the re-placing state is kept: a state damaged on
/// disk, which a patch would read as some other link's, is not read.
pub fn state_check_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-incr-check")
}

/// The re-placing state, if its checksum says it is what a link wrote.
pub fn read_state(cache: bald_input_cache_state::CacheRead<'_>) -> Option<Vec<u8>> {
    let bytes = read_bounded(&state_path(cache)?, STATE_LIMIT)?;
    let check = read_bounded(&state_check_path(cache)?, 4)?;
    (check == bald_input_cache_check::blob_check(&bytes).to_le_bytes()).then_some(bytes)
}

/// Save the state's checksum for `bytes` as they are now on disk.
fn save_check(cache: bald_input_cache_state::CacheRead<'_>, bytes: &[u8]) -> Option<()> {
    save_bytes(&state_check_path(cache)?, &bald_input_cache_check::blob_check(bytes).to_le_bytes())
}

/// Drop the re-placing state before a full link writes the image: should
/// the link fail to write a new one, no patch reads the old.
pub fn forget_state(context: &InputContext<'_>) {
    bald_pe_relink_artifact::forget(context);
    (context.cache_read().cache_path().into_iter()).for_each(bald_pe_relink_warnings::forget);
    for path in (state_path(context.cache_read()).into_iter())
        .chain(state_check_path(context.cache_read()))
        .chain(uses_paths(context.cache_read()).into_iter().flatten())
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Where the re-placing state's use-count tables (`bald_pdb_uses`) are kept.
pub fn uses_paths(cache: bald_input_cache_state::CacheRead<'_>) -> Option<[PathBuf; 2]> {
    let path = state_path(cache)?;
    Some([".types", ".globals"].map(|suffix| {
        let mut path = path.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    }))
}

/// Save a full link's re-placing state, or say why it could not be.
pub fn save_state(
    context: &InputContext<'_>,
    bytes: &[u8],
    uses: Option<&[Vec<u8>; 2]>,
    snapshot: Option<&[u8]>,
) -> Result<bool, String> {
    let churn = bald_input_cache_state::args_identity(context.cache_read()).map_or(0, |args| args.churn_args_hash());
    if let Some(packed) = snapshot.and_then(|s| bald_pe_incr_container::pack(bytes, s, uses, churn))
        && let Some(path) = state_path(context.cache_read())
    {
        if save_bytes(&path, &packed).is_none() || save_check(context.cache_read(), &packed).is_none() {
            forget_state(context);
            return Err("cannot publish packed incremental state".into());
        }
        if let Some(path) = patch_path(context.cache_read())
            && let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            forget_state(context);
            return Err("cannot retire the previous patch snapshot".into());
        }
        if let Some(path) = churn_path(context.cache_read()) {
            let _ = std::fs::remove_file(path);
        }
        return Ok(true);
    }

    // The PDB's use counts, if it has a PDB to patch: without them a patch
    // would retire nothing, or the wrong records, so it links in full.
    if let Some(paths) = uses_paths(context.cache_read()) {
        let saved = match uses {
            Some(uses) => (paths.iter().zip(uses)).all(|(p, b)| save_bytes(p, b).is_some()),
            None => paths.iter().all(|path| std::fs::remove_file(path).is_ok() || !path.exists()),
        };
        if !saved {
            forget_state(context);
            return Err("cannot write the incremental link's use counts".into());
        }
    }
    if let Some(path) = state_path(context.cache_read()) {
        if bytes.len() > STATE_LIMIT {
            let _ = std::fs::remove_file(&path);
        } else if save_bytes(&path, bytes).is_none() || save_check(context.cache_read(), bytes).is_none() {
            let _ = std::fs::remove_file(&path);
            return Err(format!("cannot write the incremental link state {}", path.display()));
        }
    }
    if let Some(path) = churn_path(context.cache_read())
        && let Some(args) = bald_input_cache_state::args_identity(context.cache_read())
    {
        let _ = save_bytes(&path, &args.churn_args_hash().to_le_bytes());
    }
    Ok(false)
}

/// Where the arguments' hash without rustc's codegen-unit objects is kept
/// (`ArgumentIdentity::churn_args_hash`), for links whose set of those
/// objects changed.
fn churn_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    named_path(cache, ".pe-churn")
}

pub fn save_patch(context: &InputContext<'_>, bytes: &[u8]) {
    if let Some(path) = patch_path(context.cache_read()) {
        save_within(&path, bytes, SNAPSHOT_LIMIT);
    }
}

/// Prefer the ordinary snapshot; packed PE32 snapshots preload their state so
/// a patch reads its publication only once.
pub fn load(cache: bald_input_cache_state::CacheRead<'_>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    if let Some(snapshot) = patch_path(cache).and_then(|p| read_bounded(&p, SNAPSHOT_LIMIT)) {
        return (Some(snapshot), None);
    }
    let state = read_state(cache);
    let snapshot =
        state.as_deref().and_then(bald_pe_incr_container::View::parse).and_then(|p| p.snapshot().map(<[u8]>::to_vec));
    (snapshot, state)
}
pub fn churn_hash(cache: bald_input_cache_state::CacheRead<'_>) -> Option<[u8; 8]> {
    use std::io::Read;
    if let Some(bytes) = churn_path(cache).and_then(|p| read_bounded(&p, 8)) {
        return bytes.try_into().ok();
    }
    let mut file = bald_input_cache_io::open_regular(&state_path(cache)?, false).ok()?;
    let mut header = [0; 72];
    file.read_exact(&mut header).ok()?;
    if &header[..8] != b"BPEBUNDL" {
        return None;
    }
    header[64..72].try_into().ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn corrupt_reserve_scales_cannot_overflow_or_disable_growth() {
        let scales = super::parse_scales(".text 0\n.data 4294967295\n.rdata 2147483648\n.pdata 17\n.tls 1\n.CRT 16\n");
        assert_eq!(scales, vec![(b".tls".to_vec(), 1), (b".CRT".to_vec(), 16)]);
        for scale in 1..=16 {
            assert_eq!(super::parse_scales(&format!(".text {scale}"))[0].1, scale);
        }
    }
}
