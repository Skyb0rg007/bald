//! LLVM-compatible build identifiers over the completed output, including a
//! space-filled identifier placeholder. Hashes use LLVM's 1 MiB chunk tree.
use crate::binary::{name, section, uint};
use anyhow::{Result, bail};
use sha1::{Digest, Sha1};

#[derive(Clone, Debug)]
pub enum BuildId {
    Fast,
    Sha1,
    Uuid,
    Hex(Vec<u8>),
}
impl BuildId {
    pub fn parse(value: &str) -> Result<Option<Self>> {
        Ok(Some(match value {
            "none" => return Ok(None),
            "fast" => Self::Fast,
            "sha1" | "tree" => Self::Sha1,
            "uuid" => Self::Uuid,
            hex if hex.starts_with("0x") => {
                // As in lld, digits pair up from the left; an odd last digit
                // is a byte of its own.
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                for pair in hex.as_bytes()[2..].chunks(2) {
                    let digits = std::str::from_utf8(pair)
                        .ok()
                        .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
                    let Some(digits) = digits else {
                        bail!(
                            "not a hexadecimal value: {}",
                            String::from_utf8_lossy(pair)
                        );
                    };
                    bytes.push(u8::from_str_radix(digits, 16)?);
                }
                Self::Hex(bytes)
            }
            _ => bail!("unknown build ID style: {value}"),
        }))
    }
    pub fn append(&self, output: &mut Vec<u8>) -> Result<()> {
        let size = match self {
            Self::Fast | Self::Uuid => 16,
            Self::Sha1 => 20,
            Self::Hex(b) => b.len(),
        };
        let mut payload = Vec::new();
        name(&mut payload, "build_id");
        uint(&mut payload, size.try_into()?);
        payload.resize(payload.len() + size, b' ');
        section(output, 0, &payload);
        let bytes = match self {
            Self::Hex(bytes) => bytes.clone(),
            Self::Sha1 => {
                let mut hashes = Vec::new();
                for chunk in output.chunks(1024 * 1024) {
                    hashes.extend(Sha1::digest(chunk));
                }
                Sha1::digest(hashes).to_vec()
            }
            Self::Fast => {
                let mut hashes = Vec::new();
                for chunk in output.chunks(1024 * 1024) {
                    hashes.extend(twox_hash::XxHash3_64::oneshot(chunk).to_le_bytes());
                }
                let hash = twox_hash::XxHash3_64::oneshot(&hashes).to_le_bytes();
                let mut sha = Sha1::new();
                sha.update([
                    0xa1, 0xfa, 0x48, 0x2d, 0x0e, 0x22, 0x03, 0x8d, 0x33, 0x8b, 0x52, 0x1c, 0xd6,
                    0xd2, 0x12, 0xb2,
                ]);
                sha.update(hash);
                uuid(sha.finalize()[..16].to_vec(), 5)
            }
            Self::Uuid => {
                let mut bytes = vec![0; 16];
                getrandom::fill(&mut bytes)
                    .map_err(|e| anyhow::anyhow!("build ID entropy source: {e}"))?;
                uuid(bytes, 4)
            }
        };
        let offset = output.len() - size;
        output[offset..].copy_from_slice(&bytes);
        Ok(())
    }
}
fn uuid(mut bytes: Vec<u8>, version: u8) -> Vec<u8> {
    bytes[6] = (version << 4) | (bytes[6] & 0x0f);
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

#[cfg(test)]
mod tests {
    use super::BuildId;

    #[test]
    fn hex_digits_pair_from_the_left_like_lld() {
        let hex = |text| match BuildId::parse(text).unwrap() {
            Some(BuildId::Hex(bytes)) => bytes,
            _ => panic!("not a hexadecimal build ID"),
        };
        assert_eq!(hex("0xABC"), [0xab, 0x0c]);
        assert_eq!(hex("0x0102"), [1, 2]);
        assert!(hex("0x").is_empty());
        for (text, pair) in [("0xzz", "zz"), ("0x+1", "+1"), ("0x12g", "g")] {
            assert_eq!(
                BuildId::parse(text).unwrap_err().to_string(),
                format!("not a hexadecimal value: {pair}")
            );
        }
    }
}
