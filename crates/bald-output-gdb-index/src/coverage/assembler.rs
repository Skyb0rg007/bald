//! Prove that a missing pubnames contribution has no indexable DIEs.
//!
//! GDB's `tag_interesting_for_index` excludes `DW_TAG_label`. A flat assembler
//! CU containing only labels therefore needs its address ranges, but no name
//! entries. Unknown languages, child tags, forms and split units fail closed.
//! https://gnu.googlesource.com/binutils-gdb/+/refs/heads/master/gdb/dwarf2/abbrev.c

use bald_dwarf_read::{
    AttrSpec, DW_FORM_ADDR, DW_FORM_DATA1, DW_FORM_DATA2, DW_FORM_DATA4, DW_FORM_DATA8,
    DW_FORM_FLAG, DW_FORM_FLAG_PRESENT, DW_FORM_IMPLICIT_CONST, DW_FORM_LINE_STRP, DW_FORM_SDATA,
    DW_FORM_SEC_OFFSET, DW_FORM_STRING, DW_FORM_STRP, DW_FORM_UDATA, Reader, Value, read_form,
};
use std::collections::BTreeMap;

use bald_output_gdb_units::{DebugSections, Unit};

const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_LABEL: u64 = 0x0a;
const DW_AT_LANGUAGE: u64 = 0x13;
const DW_LANG_MIPS_ASSEMBLER: u64 = 0x8001;

struct Decl {
    tag: u64,
    children: bool,
    attrs: Vec<AttrSpec>,
}

fn declarations(sections: &DebugSections<'_>, unit: &Unit) -> Option<BTreeMap<u64, Decl>> {
    let mut reader = Reader::at(sections.abbrev, usize::try_from(unit.abbrev_offset).ok()?).ok()?;
    let mut decls = BTreeMap::new();
    loop {
        let code = reader.uleb().ok()?;
        if code == 0 {
            return Some(decls);
        }
        let tag = reader.uleb().ok()?;
        let children = match reader.u8().ok()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut attrs: Vec<AttrSpec> = Vec::new();
        loop {
            let (attr, form) = (reader.uleb().ok()?, reader.uleb().ok()?);
            if attr == 0 && form == 0 {
                break;
            }
            // This is a bounded proof of a simple shape, not a DWARF limit.
            if attr == 0
                || form == 0
                || attrs.len() == 16
                || attrs.iter().any(|spec| spec.attr == attr)
            {
                return None;
            }
            let implicit_const = if form == DW_FORM_IMPLICIT_CONST {
                reader.sleb().ok()?
            } else {
                0
            };
            attrs.push(AttrSpec {
                attr,
                form,
                implicit_const,
            });
        }
        if decls
            .insert(
                code,
                Decl {
                    tag,
                    children,
                    attrs,
                },
            )
            .is_some()
        {
            return None;
        }
    }
}

fn attributes(reader: &mut Reader<'_>, decl: &Decl, unit: &Unit, root: bool) -> Option<u64> {
    let mut language = 0;
    for spec in &decl.attrs {
        let allowed = if root {
            // name, stmt_list, PCs, language, comp_dir, producer, UTF8,
            // ranges and the address/range bases. No imports or .dwo links.
            matches!(
                spec.attr,
                0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x1b | 0x25 | 0x53 | 0x55 | 0x73 | 0x74
            )
        } else {
            // A label's name, PCs, declaration coordinates and visibility.
            matches!(spec.attr, 0x03 | 0x11 | 0x12 | 0x39 | 0x3a | 0x3b | 0x3f)
        };
        if !allowed
            || !matches!(
                spec.form,
                DW_FORM_ADDR
                    | DW_FORM_DATA1
                    | DW_FORM_DATA2
                    | DW_FORM_DATA4
                    | DW_FORM_DATA8
                    | DW_FORM_FLAG
                    | DW_FORM_FLAG_PRESENT
                    | DW_FORM_IMPLICIT_CONST
                    | DW_FORM_LINE_STRP
                    | DW_FORM_SDATA
                    | DW_FORM_SEC_OFFSET
                    | DW_FORM_STRING
                    | DW_FORM_STRP
                    | DW_FORM_UDATA
            )
        {
            return None;
        }
        let value = read_form(
            reader,
            spec.form,
            spec.implicit_const,
            unit.addr_size,
            unit.offset_size,
            unit.version,
        )
        .ok()?;
        if spec.attr == DW_AT_LANGUAGE {
            let Value::Num(value) = value else {
                return None;
            };
            language = value;
        }
    }
    Some(language)
}

/// Accept only a completely read, flat label-only assembler compilation unit.
pub(super) fn label_only_assembler(sections: &DebugSections<'_>, unit: &Unit) -> bool {
    prove(sections, unit).is_some()
}

fn prove(sections: &DebugSections<'_>, unit: &Unit) -> Option<()> {
    if !(2..=5).contains(&unit.version) || unit.type_signature.is_some() {
        return None;
    }
    if unit.version == 5 {
        let at = usize::try_from(unit.offset)
            .ok()?
            .checked_add(if unit.offset_size == 8 { 14 } else { 6 })?;
        if sections.info.get(at).copied()? != 1 {
            return None; // Skeleton, split, partial and type units stay conservative.
        }
    }
    let decls = declarations(sections, unit)?;
    let bytes = sections.info.get(..unit.end_offset)?;
    let mut reader = Reader::at(bytes, unit.die_offset)
        .ok()?
        .with_endian(sections.endian);
    let root = decls.get(&reader.uleb().ok()?)?;
    if root.tag != DW_TAG_COMPILE_UNIT
        || attributes(&mut reader, root, unit, true)? != DW_LANG_MIPS_ASSEMBLER
    {
        return None;
    }
    if root.children {
        loop {
            let code = reader.uleb().ok()?;
            if code == 0 {
                break;
            }
            let child = decls.get(&code)?;
            if child.tag != DW_TAG_LABEL || child.children {
                return None;
            }
            attributes(&mut reader, child, unit, false)?;
        }
    }
    reader
        .bytes
        .remaining()
        .iter()
        .all(|&byte| byte == 0)
        .then_some(())
}

#[cfg(test)]
mod tests;
