use super::{DigestPartial, digest_seeds, digest_tail};
use std::arch::aarch64::{vaeseq_u8, vaesmcq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vst1q_u8};

/// # Safety
/// The current CPU must support the AArch64 AES extension.
#[target_feature(enable = "aes")]
pub(super) unsafe fn digest_chunk_aes(ci: usize, chunk: &[u8]) -> DigestPartial {
    let mut h = digest_seeds(ci);
    let mut off = 0;
    // SAFETY: seeds and each input lane contain 16 bytes; vector loads and
    // stores permit unaligned pointers, and the loop checks the whole block.
    unsafe {
        let mut states = h.map(|lane| vld1q_u8(lane.as_ptr()));
        let zero = vdupq_n_u8(0);
        while off + 128 <= chunk.len() {
            for (lane, state) in states.iter_mut().enumerate() {
                // ARM AESE adds its key before substitution. A zero key,
                // followed by AESMC and XOR, matches x86 AESENC exactly.
                *state = veorq_u8(
                    vaesmcq_u8(vaeseq_u8(*state, zero)),
                    vld1q_u8(chunk.as_ptr().add(off + lane * 16)),
                );
            }
            off += 128;
        }
        for (lane, state) in h.iter_mut().zip(states) {
            vst1q_u8(lane.as_mut_ptr(), state);
        }
    }
    digest_tail(h, chunk, off)
}
