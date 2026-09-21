use anyhow::{Result, ensure};
use bald_wasm_binary::binary::{Reader, uint};
pub const INDIRECT: &str = "__indirect_function_table";
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TableType {
    pub element: u32,
    pub wide: bool,
    pub minimum: u64,
    pub maximum: Option<u64>,
}
impl TableType {
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        let element = bald_wasm_value_types::read_value(r)?;
        ensure!(
            !matches!(element, 0x7b..=0x7f),
            "unsupported table element type"
        );
        let flags = r.u32()?;
        ensure!(flags & !5 == 0, "unsupported table limits");
        let wide = flags & 4 != 0;
        let minimum = r.address(wide)?;
        let maximum = if flags & 1 != 0 {
            Some(r.address(wide)?)
        } else {
            None
        };
        ensure!(
            maximum.is_none_or(|max| minimum <= max),
            "table minimum exceeds maximum"
        );
        Ok(Self {
            element,
            wide,
            minimum,
            maximum,
        })
    }
    pub fn compatible(
        &self,
        other: &Self,
        symbol: &str,
        types: &crate::types::InputTypes,
        other_types: &crate::types::InputTypes,
    ) -> bool {
        // LLVM emits MVP placeholders with different minima and even table32
        // types in table64 objects. The linker constructs this table's limits.
        if symbol == INDIRECT {
            self.element == 0x70 && other.element == 0x70
        } else {
            self.wide == other.wide
                && self.minimum == other.minimum
                && self.maximum == other.maximum
                && crate::types::same_value(self.element, types, other.element, other_types)
        }
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        bald_wasm_value_types::write_value(out, self.element);
        uint(
            out,
            u32::from(self.maximum.is_some()) | (u32::from(self.wide) << 2),
        );
        bald_binary_write::write_uleb128(out, self.minimum);
        if let Some(max) = self.maximum {
            bald_binary_write::write_uleb128(out, max);
        }
    }
}
