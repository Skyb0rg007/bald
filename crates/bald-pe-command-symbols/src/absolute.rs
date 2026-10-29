//! Command-line absolute values outside the COFF record's u32 domain.
use bald_script_expr::Expr;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;

/// Avoid an additional values allocation for ordinary 32-bit COFF absolutes.
pub fn wide_values(values: &[(String, u64)]) -> Vec<u64> {
    if values.iter().any(|(_, value)| *value > u64::from(u32::MAX)) {
        values.iter().map(|(_, value)| *value).collect()
    } else {
        Vec::new()
    }
}

/// Repeated numeric --defsym arguments become an ordered assignment program.
/// Keep their last values; expressions that need a linker-script environment
/// continue through the frontend's existing unsupported-script diagnostic.
pub fn numeric_assignments(sections: &Sections) -> Option<Vec<(String, u64)>> {
    let mut values: Vec<(String, u64)> = Vec::new();
    let mut positions: FxHashMap<&[u8], usize> = FxHashMap::default();
    for assign in sections.only_assignments()? {
        if assign.provide || assign.hidden {
            return None;
        }
        let Expr::Num(value) =
            bald_script_fold::fold_constants_for(assign.expr.clone(), false).ok()?
        else {
            return None;
        };
        let name = assign.name.as_bytes();
        if let Some(&index) = positions.get(name) {
            values[index].1 = value;
        } else {
            positions.insert(name, values.len());
            values.push((assign.name.to_string(), value));
        }
    }
    Some(values)
}
