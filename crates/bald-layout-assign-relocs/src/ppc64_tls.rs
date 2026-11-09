//! Retained records follow the GD/IE instruction rewrites, not the input sequence.
use bald_elf_ppc64::{
    R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16, R_PPC64_GOT_TLSGD16_HA, R_PPC64_GOT_TLSGD16_LO,
    R_PPC64_GOT_TLSLD_PCREL34, R_PPC64_GOT_TLSLD16, R_PPC64_GOT_TLSLD16_HA, R_PPC64_GOT_TLSLD16_HI,
    R_PPC64_GOT_TLSLD16_LO, R_PPC64_GOT_TPREL_PCREL34, R_PPC64_GOT_TPREL16_DS, R_PPC64_GOT_TPREL16_HA,
    R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_REL24_P9NOTOC, R_PPC64_TLS, R_PPC64_TLSGD,
    R_PPC64_TLSLD, R_PPC64_TPREL16_HA, R_PPC64_TPREL16_LO, R_PPC64_TPREL16_LO_DS, R_PPC64_TPREL34, tls_d_form,
};
use bald_input_types::ObjectFile;
use bald_reloc_records::Relocations;
use bald_reloc_scan_ppc64::{
    MarkerSite, TlsForm, gd_form, ie_form, ld_form, marker_site, section_has_ie_markers, section_has_tls_markers,
};

#[derive(Default)]
pub struct Records {
    markers: Option<bool>,
    ie: Option<bool>,
    call: Option<u64>,
}
pub struct Rewrite {
    pub kind: u32,
    pub offset: u64,
    pub consumed: bool,
    pub module: bool,
}
impl Records {
    pub fn rewrite(
        &mut self,
        object: &ObjectFile<'_>,
        records: &Relocations<'_>,
        at: usize,
        bound: bool,
        bytes: &[u8],
    ) -> Option<Rewrite> {
        let rela = records.at(at);
        let kind = rela.rtype();
        let insn = rela.r_offset & !3;
        let field = u64::from(object.big_endian) * 2;
        if matches!(kind, R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC) && self.call == Some(insn) {
            return Some(Rewrite { kind: 0, offset: rela.r_offset, consumed: true, module: false });
        }
        let mut module = false;
        let (kind, offset) = match kind {
            R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TLSLD16_LO
            | R_PPC64_GOT_TLSLD16_HI
            | R_PPC64_GOT_TLSLD16_HA
            | R_PPC64_GOT_TLSLD_PCREL34
            | R_PPC64_TLSLD => {
                let markers = *self.markers.get_or_insert_with(|| section_has_tls_markers(object, records));
                if ld_form(false, markers) == TlsForm::Keep {
                    return None;
                }
                module = true;
                match kind {
                    R_PPC64_GOT_TLSLD16_HA => {
                        return Some(Rewrite { kind: 0, offset: rela.r_offset, consumed: true, module: false });
                    }
                    R_PPC64_GOT_TLSLD_PCREL34 => (R_PPC64_TPREL34, rela.r_offset),
                    R_PPC64_TLSLD => {
                        self.call = Some(insn);
                        match marker_site(records, at) {
                            MarkerSite::Call { pcrel: false } => (R_PPC64_TPREL16_LO, insn + 4 + field),
                            MarkerSite::Call { .. } | MarkerSite::InlinePlt { .. } => {
                                return Some(Rewrite { kind: 0, offset: insn, consumed: true, module: false });
                            }
                        }
                    }
                    _ => (R_PPC64_TPREL16_HA, rela.r_offset),
                }
            }
            R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSGD16_LO
            | R_PPC64_GOT_TLSGD16_HA
            | R_PPC64_GOT_TLSGD_PCREL34
            | R_PPC64_TLSGD => {
                let markers = *self.markers.get_or_insert_with(|| section_has_tls_markers(object, records));
                let form = gd_form(false, bound, markers);
                if form == TlsForm::Keep {
                    return None;
                }
                if kind == R_PPC64_TLSGD {
                    self.call = Some(insn);
                    match marker_site(records, at) {
                        MarkerSite::Call { pcrel: false } => {}
                        MarkerSite::Call { pcrel: true } if form == TlsForm::InitialExec => {
                            return Some(Rewrite { kind: R_PPC64_TLS, offset: insn, consumed: false, module: false });
                        }
                        MarkerSite::Call { .. } | MarkerSite::InlinePlt { .. } => {
                            return Some(Rewrite { kind: 0, offset: insn, consumed: true, module: false });
                        }
                    }
                }
                match (form, kind) {
                    (TlsForm::LocalExec, R_PPC64_GOT_TLSGD16_HA) => (0, rela.r_offset),
                    (TlsForm::LocalExec, R_PPC64_GOT_TLSGD_PCREL34) => (R_PPC64_TPREL34, rela.r_offset),
                    (TlsForm::LocalExec, R_PPC64_TLSGD) if rela.r_offset & 1 != 0 => (0, insn),
                    (TlsForm::LocalExec, R_PPC64_TLSGD) => (R_PPC64_TPREL16_LO, insn + 4 + field),
                    (TlsForm::LocalExec, _) => (R_PPC64_TPREL16_HA, rela.r_offset),
                    (TlsForm::InitialExec, R_PPC64_GOT_TLSGD16_HA) => (R_PPC64_GOT_TPREL16_HA, rela.r_offset),
                    (TlsForm::InitialExec, R_PPC64_GOT_TLSGD_PCREL34) => (R_PPC64_GOT_TPREL_PCREL34, rela.r_offset),
                    (TlsForm::InitialExec, R_PPC64_TLSGD) => {
                        (R_PPC64_TLS, if rela.r_offset & 1 != 0 { rela.r_offset } else { insn + 4 })
                    }
                    (TlsForm::InitialExec, _) => (R_PPC64_GOT_TPREL16_LO_DS, rela.r_offset),
                    (TlsForm::Keep, _) => return None,
                }
            }
            R_PPC64_GOT_TPREL16_HA
            | R_PPC64_GOT_TPREL16_LO_DS
            | R_PPC64_GOT_TPREL16_DS
            | R_PPC64_GOT_TPREL_PCREL34
            | R_PPC64_TLS => {
                let markers = *self.ie.get_or_insert_with(|| section_has_ie_markers(records));
                if ie_form(false, bound, markers) != TlsForm::LocalExec {
                    return None;
                }
                match kind {
                    R_PPC64_GOT_TPREL16_HA => (0, rela.r_offset),
                    R_PPC64_GOT_TPREL_PCREL34 => (R_PPC64_TPREL34, rela.r_offset),
                    R_PPC64_TLS if rela.r_offset & 1 != 0 => (0, insn),
                    R_PPC64_TLS => {
                        let word: [u8; 4] = bytes.get(insn as usize..insn as usize + 4)?.try_into().ok()?;
                        let word = if object.big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) };
                        let (_, ds) = tls_d_form(word)?;
                        (if ds { R_PPC64_TPREL16_LO_DS } else { R_PPC64_TPREL16_LO }, insn + field)
                    }
                    _ => (R_PPC64_TPREL16_HA, rela.r_offset),
                }
            }
            _ => return None,
        };
        Some(Rewrite { kind, offset, consumed: false, module })
    }
}
