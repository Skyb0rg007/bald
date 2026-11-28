#![forbid(unsafe_code)]

use bald_binary_read::endian::{ByteOrder, Le};
pub mod codec;
#[derive(Clone, Copy)]
pub struct GuidHash {
    a: u64,
    b: u64,
}

impl Default for GuidHash {
    fn default() -> Self {
        Self::new()
    }
}

impl GuidHash {
    pub fn new() -> Self {
        Self { a: 0xcbf2_9ce4_8422_2325, b: 0x8422_2325_cbf2_9ce4 }
    }

    /// Auto-import directives are generated entirely from source objects and
    /// selected imports, already hashed separately. Their serialization order
    /// follows discovery and is not an additional input to the link identity.
    #[inline]
    pub fn object(&mut self, name: &str, digest: &[u8; 16]) {
        if !matches!(
            bald_coff_types::SyntheticObject::of(name),
            Some(bald_coff_types::SyntheticObject::AutoImport | bald_coff_types::SyntheticObject::Incremental)
        ) {
            self.mix(digest);
        }
    }

    #[inline]
    pub fn mix(&mut self, bytes: &[u8]) {
        const A_PRIME: u64 = 0x9e37_79b1_85eb_ca87;
        const B_PRIME: u64 = 0xc2b2_ae3d_27d4_eb4f;
        let Self { a, b } = self;
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            *a = (*a ^ word).rotate_left(27).wrapping_mul(A_PRIME);
            *b = (*b ^ word.swap_bytes()).rotate_left(31).wrapping_mul(B_PRIME);
        }
        let mut tail = 0u64;
        for (shift, &byte) in rest.iter().enumerate() {
            tail |= (byte as u64) << (shift * 8);
        }
        let len = bytes.len() as u64;
        *a = (*a ^ tail ^ len.rotate_left(17)).wrapping_mul(A_PRIME);
        *b = (*b ^ tail.swap_bytes() ^ len.rotate_left(41)).wrapping_mul(B_PRIME);
    }

    #[inline]
    pub fn finish(self) -> [u8; 16] {
        let mut guid = [0u8; 16];
        Le::put_at::<u64>(&mut guid, 0, avalanche(self.a));
        guid[8..].copy_from_slice(&avalanche(self.b).to_le_bytes());
        guid
    }
}

fn avalanche(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// A linear-time multiset reduction avoids depending on archive traversal or
/// interner order. Sum and xor retain duplicate multiplicity, and the count
/// separates empty input and repeated records. Object digests stay ordered.
#[derive(Default)]
pub struct GuidImports {
    sum: u128,
    xor: u128,
    count: u64,
}
impl GuidImports {
    #[inline]
    pub fn record<'a>(&mut self, fields: impl IntoIterator<Item = &'a [u8]>) {
        let mut record = GuidHash::new();
        for field in fields {
            record.mix(field);
        }
        let digest = u128::from_le_bytes(record.finish());
        self.sum = self.sum.wrapping_add(digest);
        self.xor ^= digest;
        self.count = self.count.wrapping_add(1);
    }
    #[inline]
    pub fn mix_into(self, hash: &mut GuidHash) {
        if self.count != 0 {
            hash.mix(b"coff-import-multiset");
            hash.mix(&self.count.to_le_bytes());
            hash.mix(&self.sum.to_le_bytes());
            hash.mix(&self.xor.to_le_bytes());
        }
    }
}
