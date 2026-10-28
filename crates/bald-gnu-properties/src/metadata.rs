//! Generic GNU metadata: maximum stack requirement and no-copy constraint.
use bald_layout_records::GnuProperty;

#[derive(Default)]
pub struct Metadata {
    stack: Option<u64>,
    no_copy: bool,
    pub pauth: Option<bald_aarch64_build_attributes::CoreInfo>,
}

impl Metadata {
    pub fn merge(&mut self, other: Self) {
        self.stack = self.stack.into_iter().chain(other.stack).max();
        self.no_copy |= other.no_copy;
        self.pauth = self.pauth.or(other.pauth);
    }

    pub fn append(self, properties: &mut Vec<GnuProperty>, elf32: bool) {
        if let Some(stack) = self.stack {
            properties.push(GnuProperty {
                kind: 1,
                value: stack as u32,
                upper: (stack >> 32) as u32,
                size: if elf32 { 4 } else { 8 },
                extra: 0,
            });
        }
        if self.no_copy {
            properties.push(GnuProperty {
                kind: 2,
                value: 0,
                upper: 0,
                size: 0,
                extra: 0,
            });
        }
    }
}

pub fn read(
    data: &[u8],
    big: bool,
    elf32: bool,
    sh_addralign: u64,
    lld: bool,
    four_byte: impl Fn(u32) -> bool,
    aarch64: bool,
) -> Result<(Vec<(u32, u32)>, Metadata), String> {
    let records = bald_elf_property_read::read_in(
        data,
        big,
        elf32,
        sh_addralign,
        lld,
        |kind, size| match kind {
            1 => size == if elf32 { 4 } else { 8 },
            2 => size == 0,
            _ => !four_byte(kind) || size == 4,
        },
    )?;
    let mut words = Vec::new();
    let mut metadata = Metadata::default();
    for (kind, bytes) in records {
        if aarch64 && kind == bald_aarch64_build_attributes::PAUTH_PROPERTY {
            if bytes.len() != 16 || metadata.pauth.is_some() {
                return Err(
                    "GNU_PROPERTY_AARCH64_FEATURE_PAUTH requires one 16-byte core-info record"
                        .into(),
                );
            }
            let word = |bytes: &[u8]| {
                if big {
                    u64::from_be_bytes(bytes.try_into().unwrap())
                } else {
                    u64::from_le_bytes(bytes.try_into().unwrap())
                }
            };
            metadata.pauth = Some(bald_aarch64_build_attributes::CoreInfo {
                platform: word(&bytes[..8]),
                schema: word(&bytes[8..]),
            });
        }
        match kind {
            1 => {
                let mut value = [0; 8];
                let start = if big { 8 - bytes.len() } else { 0 };
                value[start..start + bytes.len()].copy_from_slice(bytes);
                let stack = if big {
                    u64::from_be_bytes(value)
                } else {
                    u64::from_le_bytes(value)
                };
                metadata.merge(Metadata {
                    stack: Some(stack),
                    no_copy: false,
                    pauth: None,
                });
            }
            2 => metadata.no_copy = true,
            _ if bytes.len() == 4 => {
                let value = u32::from_le_bytes(bytes.try_into().unwrap());
                words.push((kind, if big { value.swap_bytes() } else { value }));
            }
            _ => {}
        }
    }
    Ok((words, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(elf32: bool, big: bool, stack: u64, no_copy: bool) -> Vec<u8> {
        let word = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut data = Vec::new();
        for v in [4, 0, 5] {
            data.extend(word(v));
        }
        data.extend(b"GNU\0");
        for v in [1, if elf32 { 4 } else { 8 }] {
            data.extend(word(v));
        }
        let value = if big {
            stack.to_be_bytes()
        } else {
            stack.to_le_bytes()
        };
        data.extend(if elf32 {
            if big { &value[4..] } else { &value[..4] }
        } else {
            &value[..]
        });
        if no_copy {
            data.extend(word(2));
            data.extend(word(0));
        }
        let size = (data.len() - 16) as u32;
        data[4..8].copy_from_slice(&word(size));
        data
    }

    #[test]
    fn merges_address_sized_stack_maximum_and_empty_no_copy_property() {
        for elf32 in [false, true] {
            for big in [false, true] {
                let large = if elf32 { 0x111100 } else { 0x1234_0000_1111 };
                let mut merged = read(
                    &note(elf32, big, large, false),
                    big,
                    elf32,
                    if elf32 { 4 } else { 8 },
                    false,
                    |_| false,
                    false,
                )
                .unwrap()
                .1;
                merged.merge(
                    read(
                        &note(elf32, big, 0x800, true),
                        big,
                        elf32,
                        if elf32 { 4 } else { 8 },
                        false,
                        |_| false,
                        false,
                    )
                    .unwrap()
                    .1,
                );
                let mut props = Vec::new();
                merged.append(&mut props, elf32);
                assert_eq!(props.len(), 2);
                assert_eq!(
                    u64::from(props[0].value) | u64::from(props[0].upper) << 32,
                    large
                );
                assert_eq!(props[0].size, if elf32 { 4 } else { 8 });
                assert_eq!(
                    (props[1].kind, props[1].size, props[1].encoded_size(elf32)),
                    (2, 0, 8)
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_sizes_and_truncated_notes() {
        let mut data = note(false, false, 8, true);
        data[20..24].copy_from_slice(&4u32.to_le_bytes());
        assert!(read(&data, false, false, 8, false, |_| false, false).is_err());
        let data = note(false, false, 8, true);
        assert!(
            read(
                &data[..data.len() - 1],
                false,
                false,
                8,
                false,
                |_| false,
                false
            )
            .is_err()
        );
    }
}
