//! How CodeView symbol records nest.

/// What closes a CodeView symbol scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nesting {
    /// Procedures, blocks, thunks and separated code: closed by S_END, or
    /// by S_PROC_ID_END for an object file's `_ID` procedures.
    Block,
    /// S_INLINESITE and S_INLINESITE2: closed by S_INLINESITE_END.
    Inline,
}

/// A CodeView symbol record's effect on scope nesting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeEdge {
    Opens(Nesting),
    Closes(Nesting),
}

/// The scope a symbol record of `kind` opens or closes, if any. It covers
/// both an object file's `.debug$S` records and a PDB module stream's,
/// whose `_ID` procedures and S_PROC_ID_END were rewritten to their plain
/// forms.
pub fn scope_edge(kind: u16) -> Option<ScopeEdge> {
    match kind {
        // S_THUNK32, S_BLOCK32, S_GPROC32, S_LPROC32, S_SEPCODE,
        // S_LPROC32_DPC, and S_LPROC32_ID, S_GPROC32_ID, S_LPROC32_DPC_ID.
        0x1102 | 0x1103 | 0x110f | 0x1110 | 0x1132 | 0x1155 | 0x1146 | 0x1147 | 0x1156 => {
            Some(ScopeEdge::Opens(Nesting::Block))
        }
        // S_INLINESITE, S_INLINESITE2.
        0x114d | 0x115d => Some(ScopeEdge::Opens(Nesting::Inline)),
        // S_END, S_PROC_ID_END.
        0x0006 | 0x114f => Some(ScopeEdge::Closes(Nesting::Block)),
        // S_INLINESITE_END.
        0x114e => Some(ScopeEdge::Closes(Nesting::Inline)),
        _ => None,
    }
}
