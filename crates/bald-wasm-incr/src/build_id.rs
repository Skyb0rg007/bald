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
        _ => return Ok(()),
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
