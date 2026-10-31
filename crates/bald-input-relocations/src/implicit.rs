//! Implicit ELF64 addend field geometry. Only the REL slow path calls this.
use anyhow::{Result, bail};
pub fn field(machine: u16, kind: u32) -> Result<(u64, u64)> {
    Ok(match (machine, kind) {
        (183, 0 | 1025 | 1026) | (243, 0 | 5) => (0, 0),
        (183, 257 | 260 | 1027 | 1030 | 1032) | (243, 2 | 3 | 7 | 9 | 11 | 58) => (8, 0),
        (183, 258 | 261 | 263..=280 | 282..=286 | 299) | (243, 1 | 6 | 8 | 10) => (4, 0),
        (183, 259 | 262) => (2, 0),
        (183, 1031) | (243, 12) => (8, 8),
        (258, 0 | 5) | (21, 0 | 20 | 21) | (22, 0 | 9 | 11) => (0, 0),
        (258, 1 | 6 | 8 | 10) | (21, 26) | (22, 4 | 5 | 19) => (4, 0),
        (258, 2 | 3 | 7 | 9 | 11 | 12)
        | (21, 22 | 38 | 44 | 68 | 73 | 78 | 248)
        | (43, 20 | 32)
        | (22, 10 | 12 | 22 | 23 | 54 | 55 | 56 | 61) => (8, 0),
        (258, 13) => (4, 4),
        (258, 14) => (8, 8),
        (22, 1) => (1, 0),
        (22, 3 | 16 | 17) => (2, 0),
        _ => bail!("unsupported implicit addend relocation {kind} for machine {machine}"),
    })
}
fn signed(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}
pub fn aarch64(kind: u32, raw: u64) -> i64 {
    match kind {
        259 | 262 => signed(raw, 16),
        258 | 261 => signed(raw, 32),
        263..=269 => signed((raw >> 5) & 65535, 16),
        279 => signed(((raw >> 5) & 16383) << 2, 16),
        273 | 280 => signed(((raw >> 5) & 524287) << 2, 21),
        274..=276 => signed((((raw >> 5) & 524287) << 2) | ((raw >> 29) & 3), 21),
        277 => signed((raw >> 10) & 4095, 12),
        278 | 284..=286 | 299 => {
            let shift = match kind {
                284 => 1,
                285 => 2,
                286 => 3,
                299 => 4,
                _ => 0,
            };
            signed(((raw >> 10) & 4095) << shift, 12 + shift)
        }
        282 | 283 => signed((raw & 0x3ffffff) << 2, 28),
        _ => raw as i64,
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn instruction_fields_have_signed_scaled_addends() {
        assert_eq!(super::aarch64(283, 0x97ffffff), -4);
        assert_eq!(super::aarch64(277, 0x913ffc00), -1);
        assert_eq!(super::aarch64(274, 0x70ffffe0), -1);
        assert_eq!(super::aarch64(286, 0xf97ffc00), -8);
        assert_eq!(super::field(243, 2).unwrap(), (8, 0));
        assert!(super::field(243, 999).is_err());
    }
}
