//! Legacy pointer lists reverse each contribution when folded into init/fini arrays.

use anyhow::{Result, ensure};
use bald_input_types::ObjectFile;

pub struct Array {
    size: u64,
    word: usize,
}

impl Array {
    /// A legacy list converted to the modern init/fini array ABI.
    /// Partial links keep the legacy names and therefore keep their bytes.
    pub fn for_section(obj: &ObjectFile<'_>, index: usize, output: &[u8]) -> Result<Option<Self>> {
        let prefix: &[u8] = match output {
            b".init_array" => b".ctors",
            b".fini_array" => b".dtors",
            _ => return Ok(None),
        };
        let section = &obj.sections[index];
        let name = obj.section_name(section);
        if name != prefix
            && name
                .strip_prefix(prefix)
                .is_none_or(|rest| !rest.starts_with(b"."))
        {
            return Ok(None);
        }
        let word = if obj.elf32 { 4 } else { 8 };
        ensure!(
            section.sh_size.is_multiple_of(word as u64),
            "{}: legacy constructor/destructor array has a partial pointer entry",
            obj.name
        );
        Ok(Some(Self {
            size: section.sh_size,
            word,
        }))
    }

    /// Move the whole pointer while retaining byte order inside it.
    pub fn offset(&self, offset: u64) -> u64 {
        if offset >= self.size {
            return offset;
        }
        let word = self.word as u64;
        self.size - word - (offset / word) * word + offset % word
    }

    pub fn reverse(&self, bytes: &mut [u8]) {
        debug_assert_eq!(bytes.len() as u64, self.size);
        if self.word == 4 {
            bytes.as_chunks_mut::<4>().0.reverse();
        } else {
            bytes.as_chunks_mut::<8>().0.reverse();
        }
    }
}

pub fn offset(obj: &ObjectFile<'_>, index: usize, output: &[u8], offset: u64) -> Result<u64> {
    Ok(Array::for_section(obj, index, output)?.map_or(offset, |array| array.offset(offset)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_permutation_preserves_each_byte_and_both_word_widths() {
        for word in [4, 8] {
            let array = Array {
                size: 3 * word as u64,
                word,
            };
            let original: Vec<_> = (0..array.size as u8).collect();
            let mut bytes = original.clone();
            array.reverse(&mut bytes);
            for (offset, byte) in original.iter().enumerate() {
                assert_eq!(bytes[array.offset(offset as u64) as usize], *byte);
            }
            assert_eq!(array.offset(array.size), array.size);
        }
    }
}
