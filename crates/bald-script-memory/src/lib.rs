//! `MEMORY` regions: named address ranges a linker script allocates output
//! sections from, and the attribute filters that pick a region for a
//! section that names none.

use bald_script_expr::Expr;

const MEMORY_READ_ONLY: u8 = 1 << 0;
const MEMORY_WRITABLE: u8 = 1 << 1;
const MEMORY_EXECUTABLE: u8 = 1 << 2;
const MEMORY_ALLOCATABLE: u8 = 1 << 3;
const MEMORY_INITIALIZED: u8 = 1 << 4;

/// A `MEMORY` region's `(rwxail)` filter for output sections that do not name
/// a region explicitly. Attributes before `!` are alternatives to accept;
/// attributes after it are alternatives to reject, as in GNU ld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryAttributes {
    accept: u8,
    reject: u8,
}

impl MemoryAttributes {
    pub fn parse(text: &str) -> Result<Self, bald_error::Diagnostic> {
        let mut accept = 0u8;
        let mut reject = 0u8;
        let mut inverted = false;
        for ch in text.bytes() {
            if ch == b'!' {
                if inverted {
                    return Err("MEMORY attributes contain more than one `!`".into());
                }
                inverted = true;
                continue;
            }
            let bit = match ch.to_ascii_lowercase() {
                b'r' => MEMORY_READ_ONLY,
                b'w' => MEMORY_WRITABLE,
                b'x' => MEMORY_EXECUTABLE,
                b'a' => MEMORY_ALLOCATABLE,
                b'i' | b'l' => MEMORY_INITIALIZED,
                _ => {
                    return Err(format!(
                        "unknown MEMORY attribute `{}` (expected r, w, x, a, i, l or !)",
                        char::from(ch)
                    )
                    .into());
                }
            };
            if inverted {
                reject |= bit;
            } else {
                accept |= bit;
            }
        }
        if accept == 0 && reject == 0 {
            return Err("MEMORY attribute list is empty".into());
        }
        Ok(Self { accept, reject })
    }

    /// Does an output section with these properties satisfy the filter?
    pub fn matches(
        self,
        writable: bool,
        allocatable: bool,
        executable: bool,
        initialized: bool,
    ) -> bool {
        let mut attributes = if writable {
            MEMORY_WRITABLE
        } else {
            MEMORY_READ_ONLY
        };
        if allocatable {
            attributes |= MEMORY_ALLOCATABLE;
        }
        if executable {
            attributes |= MEMORY_EXECUTABLE;
        }
        if initialized {
            attributes |= MEMORY_INITIALIZED;
        }
        attributes & self.accept != 0 && attributes & self.reject == 0
    }
}

/// One `MEMORY` region: a named address range output sections are
/// allocated from, and whose exhaustion is an error rather than a silent
/// overlap.
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub name: String,
    pub attributes: Option<MemoryAttributes>,
    pub origin: Expr,
    pub length: Expr,
}
