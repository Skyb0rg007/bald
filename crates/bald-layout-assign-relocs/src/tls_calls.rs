//! Calls overwritten by executable traditional TLS relaxation.
use bald_elf_types::{
    R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PREL21,
    R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSLD_ADD_LO12_NC, R_AARCH64_TLSLD_ADR_PREL21,
};
use bald_input_types::{ObjectFile, SymbolId};

pub fn consumed(
    obj: &ObjectFile<'_>,
    previous: Option<bald_elf_abi::Rela>,
    call: bald_elf_abi::Rela,
) -> bool {
    if !matches!(call.rtype(), R_AARCH64_CALL26 | R_AARCH64_JUMP26) {
        return false;
    }
    let Some(previous) = previous else {
        return false;
    };
    let distance = match previous.rtype() {
        R_AARCH64_TLSGD_ADD_LO12_NC
        | R_AARCH64_TLSGD_ADR_PREL21
        | R_AARCH64_TLSLD_ADD_LO12_NC
        | R_AARCH64_TLSLD_ADR_PREL21 => 4,
        R_AARCH64_TLSGD_MOVW_G0_NC => 8,
        _ => return false,
    };
    previous.r_offset.checked_add(distance) == Some(call.r_offset)
        && obj
            .symbols
            .get(SymbolId::from_u32(call.sym()).index())
            .is_some_and(|sym| obj.sym_name(sym) == b"__tls_get_addr")
}
