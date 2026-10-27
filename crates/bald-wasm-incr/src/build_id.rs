//! Rebuild the content-derived identifier over a proven byte patch. The
//! normal writer appends this custom section last; reuse its implementation
//! so placeholder bytes and LLVM's chunk-tree hashing stay identical.

use bald_wasm_binary::build_id::BuildId;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};

pub fn refresh(
    id: &BuildId,
    file: &mut File,
    writes: &mut super::Writes,
    output_size: u64,
) -> Result<(), String> {
    let size = match id {
        BuildId::Fast => 16,
        BuildId::Sha1 => 20,
        BuildId::Uuid | BuildId::Hex(_) => return Ok(()),
    };
    let mut section = Vec::new();
    id.append(&mut section).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    bytes.resize(
        usize::try_from(output_size).map_err(|_| "output size overflow")?,
        0,
    );
    for (at, data) in writes.iter() {
        let at = usize::try_from(*at).map_err(|_| "patch offset does not fit in memory")?;
        bytes
            .get_mut(at..at.checked_add(data.len()).ok_or("patch offset overflow")?)
            .ok_or("a patch lies outside the output")?
            .copy_from_slice(data);
    }
    let start = bytes
        .len()
        .checked_sub(section.len())
        .ok_or("missing build ID section")?;
    let prefix = section.len() - size;
    if bytes.get(start..start + prefix) != Some(&section[..prefix]) {
        return Err("the output does not end in its recorded build ID section".into());
    }
    bytes.truncate(start);
    id.append(&mut bytes).map_err(|e| e.to_string())?;
    let at = bytes.len() - size;
    writes.push((at as u64, bytes[at..].to_vec()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::refresh;
    use bald_wasm_binary::build_id::BuildId;
    use std::io::{Seek as _, SeekFrom, Write as _};

    #[test]
    fn refresh_matches_fresh_hashes_and_declines_incompatible_tails() {
        let path = std::env::temp_dir().join(format!("bald-build-id-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        for id in [BuildId::Fast, BuildId::Sha1] {
            let mut bytes = b"\0asm\x01\0\0\0original-body".to_vec();
            let body_len = bytes.len();
            id.append(&mut bytes).unwrap();
            file.set_len(0).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&bytes).unwrap();
            let mut writes = vec![(8, b"modified-body".to_vec())];
            refresh(&id, &mut file, &mut writes, bytes.len() as u64).unwrap();
            for (at, value) in writes {
                bytes[at as usize..at as usize + value.len()].copy_from_slice(&value);
            }
            let mut fresh = bytes[..body_len].to_vec();
            id.append(&mut fresh).unwrap();
            assert_eq!(bytes, fresh);
            // A plausible length alone cannot authorize writing another tail.
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&vec![0; bytes.len()]).unwrap();
            let mut writes = Vec::new();
            assert!(refresh(&id, &mut file, &mut writes, bytes.len() as u64).is_err());
            assert!(writes.is_empty());
        }
        drop(file);
        std::fs::remove_file(path).unwrap();
    }
}
