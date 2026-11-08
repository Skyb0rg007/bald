//! Length-prefixed binary frames for the private, synchronous plugin session.
use anyhow::{Context, Result, ensure};
use std::io::{Read, Write};

pub fn number(out: &mut impl Write, value: usize) -> Result<()> {
    wide(out, value as u64)
}
pub fn wide(out: &mut impl Write, value: u64) -> Result<()> {
    out.write_all(&value.to_le_bytes())?;
    Ok(())
}
pub fn bytes(out: &mut impl Write, value: &[u8]) -> Result<()> {
    number(out, value.len())?;
    out.write_all(value)?;
    Ok(())
}
pub fn strings(out: &mut impl Write, values: &[String]) -> Result<()> {
    number(out, values.len())?;
    for value in values {
        bytes(out, value.as_bytes())?;
    }
    Ok(())
}
pub fn read_number(input: &mut impl Read) -> Result<usize> {
    usize::try_from(read_wide(input)?).context("isolated LTO value is too large")
}
pub fn read_wide(input: &mut impl Read) -> Result<u64> {
    let mut bytes = [0; 8];
    input.read_exact(&mut bytes).context("reading isolated LTO session")?;
    Ok(u64::from_le_bytes(bytes))
}
pub fn read_bytes(input: &mut impl Read) -> Result<Vec<u8>> {
    let size = read_number(input)?;
    // Bitcode can be large; read only bytes actually supplied by the peer,
    // without reserving an untrusted length before detecting truncation.
    let mut bytes = Vec::new();
    input.take(size as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == size, "truncated isolated LTO frame");
    Ok(bytes)
}
pub fn read_string(input: &mut impl Read) -> Result<String> {
    String::from_utf8(read_bytes(input)?).context("isolated LTO string is not UTF-8")
}
pub fn count(input: &mut impl Read) -> Result<usize> {
    read_number(input)
}
pub fn read_strings(input: &mut impl Read) -> Result<Vec<String>> {
    (0..count(input)?).map(|_| read_string(input)).collect()
}
pub fn ready(out: &mut impl Write) -> Result<()> {
    number(out, 0)?;
    out.flush()?;
    Ok(())
}
pub fn response(input: &mut impl Read) -> Result<()> {
    match read_number(input)? {
        0 => {}
        2 => {
            return Err(bald_lto_abi::OnloadFailed {
                path: read_string(input)?,
                status: u32::try_from(read_wide(input)?)? as i32,
            }
            .into());
        }
        _ => anyhow::bail!("isolated LTO plugin: {}", read_string(input)?),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{bytes, number, read_bytes, read_strings, read_wide, response, strings, wide};

    #[test]
    fn truncated_and_oversized_frames_are_rejected_before_allocating_their_declared_size() {
        let mut frame = Vec::new();
        number(&mut frame, usize::MAX).unwrap();
        assert!(read_bytes(&mut frame.as_slice()).is_err());
        frame.clear();
        bytes(&mut frame, b"abc").unwrap();
        frame.pop();
        assert!(read_bytes(&mut frame.as_slice()).is_err());
    }
    #[test]
    fn abi_sizes_and_onload_errors_survive_the_channel() {
        let mut frame = Vec::new();
        wide(&mut frame, u64::MAX).unwrap();
        assert_eq!(read_wide(&mut frame.as_slice()).unwrap(), u64::MAX);
        frame.clear();
        number(&mut frame, 2).unwrap();
        bytes(&mut frame, b"plugin.so").unwrap();
        wide(&mut frame, u32::MAX as u64).unwrap();
        let error = response(&mut frame.as_slice()).unwrap_err();
        let error = error.downcast_ref::<bald_lto_abi::OnloadFailed>().unwrap();
        assert_eq!(error.path, "plugin.so");
        assert_eq!(error.status, -1);
    }
    #[test]
    fn module_names_and_options_keep_their_exact_boundaries() {
        let names = ["a(b).bc".into(), "option with spaces".into(), String::new()];
        let mut frame = Vec::new();
        strings(&mut frame, &names).unwrap();
        assert_eq!(read_strings(&mut frame.as_slice()).unwrap(), names);
    }
}
