//! The expression environment available while a fill is parsed.
use bald_script_decls::MemoryRegion;
use bald_script_env::BaseEnv;
use bald_script_expr::Expr;
use bald_script_operators::{BinOp, ConstantKind};
use std::cell::RefCell;

// Each region query enters the general expression evaluator. Keep this
// independent nesting bound small enough for the default Rust test stack.
const REGION_QUERY_LIMIT: usize = 32;

pub struct FillEnv<'a> {
    pub lld: bool,
    pub pages: (Option<u64>, Option<u64>),
    pub regions: &'a [MemoryRegion],
    pub aliases: &'a [(bald_script_name::Name, bald_script_name::Name)],
    pub active: RefCell<Vec<(usize, bool)>>,
    pub missing_regions: Option<&'a RefCell<Vec<bald_script_name::Name>>>,
}
impl FillEnv<'_> {
    fn region(&self, name: &[u8], origin: bool) -> Option<u64> {
        if !self.lld {
            if let Some(missing) = self.missing_regions
                && !self.regions.iter().any(|region| region.name == name)
                && !self.aliases.iter().any(|(alias, _)| alias == name)
                && !missing.borrow().iter().any(|existing| existing == name)
            {
                missing.borrow_mut().push(name.into());
            }
            return Some(if origin { 0 } else { u64::MAX });
        }
        let name = self
            .aliases
            .iter()
            .find(|(alias, _)| alias == name)
            .map_or(name, |(_, target)| target.as_bytes());
        let (index, region) = self
            .regions
            .iter()
            .enumerate()
            .rev()
            .find(|(_, region)| region.name == name)?;
        let key = (index, origin);
        if self.active.borrow().contains(&key) || self.active.borrow().len() >= REGION_QUERY_LIMIT {
            return None;
        }
        self.active.borrow_mut().push(key);
        let value = bald_script_expr::eval(
            if origin {
                &region.origin
            } else {
                &region.length
            },
            self,
        )
        .ok();
        self.active.borrow_mut().pop();
        value
    }
}
impl BaseEnv for FillEnv<'_> {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0, 0))
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn section_align(&self, _: &[u8]) -> Option<u64> {
        Some(1)
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.region(name, true)
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.region(name, false)
    }
    fn max_page_size(&self) -> u64 {
        if self.lld {
            0
        } else {
            self.pages.0.unwrap_or(0)
        }
    }
    fn common_page_size(&self) -> u64 {
        self.pages.1.unwrap_or(0)
    }
}

/// Rewrite only parse-stage consumers; layout expressions keep their usual rules.
pub fn evaluate(mut expression: Expr, env: &FillEnv<'_>) -> bald_script_parse_state::Result<u64> {
    if env.lld {
        validate_regions(&expression, env)?;
    }
    prepare(&mut expression, env)?;
    bald_script_expr::eval(&expression, env).map_err(|error| error.to_string().into())
}
#[expect(clippy::wildcard_enum_match_arm)]
fn validate_regions(e: &Expr, env: &FillEnv<'_>) -> bald_script_parse_state::Result<()> {
    match e {
        Expr::Origin(name) | Expr::Length(name) => {
            let name = env
                .aliases
                .iter()
                .find(|(alias, _)| alias == name)
                .map_or(name.as_bytes(), |(_, target)| target.as_bytes());
            if !env.regions.iter().any(|region| region.name == name) {
                return Err(format!(
                    "memory region not defined: {}",
                    String::from_utf8_lossy(name)
                )
                .into());
            }
        }
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::DataSegmentEnd(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _)
        | Expr::Align(None, a) => validate_regions(a, env)?,
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b)
        | Expr::Align(Some(a), b) => {
            validate_regions(a, env)?;
            validate_regions(b, env)?;
        }
        Expr::Cond(c, a, b) => {
            validate_regions(c, env)?;
            validate_regions(a, env)?;
            validate_regions(b, env)?;
        }
        Expr::Chain(first, rest) => {
            validate_regions(first, env)?;
            for (_, child) in rest {
                validate_regions(child, env)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
fn prepare(e: &mut Expr, env: &FillEnv<'_>) -> bald_script_parse_state::Result<()> {
    let lld = env.lld;
    match e {
        Expr::Constant(ConstantKind::CommonPageSize) if lld => {
            return Err("unable to calculate page size".into());
        }
        Expr::SizeOf(_)
        | Expr::AlignOf(_)
        | Expr::Addr(_)
        | Expr::LoadAddr(_)
        | Expr::SizeOfHeaders
            if !lld =>
        {
            return Err("nonconstant expression for fill value".into());
        }
        Expr::Dot if lld => return Err("unable to get location counter value".into()),
        Expr::Align(None, _) if !lld => return Err("nonconstant expression for fill value".into()),
        Expr::Align(Some(first), second) => {
            prepare(first, env)?;
            prepare(second, env)?;
            if lld {
                let value =
                    bald_script_expr::eval(first, env).map_err(|error| error.to_string())?;
                bald_script_expr::eval(second, env).map_err(|error| error.to_string())?;
                *e = Expr::Num(value);
            }
        }
        Expr::Align(None, a) => {
            prepare(a, env)?;
            bald_script_expr::eval(a, env).map_err(|error| error.to_string())?;
            *e = Expr::Num(0);
        }
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::DataSegmentEnd(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _) => prepare(a, env)?,
        Expr::Bin(op @ (BinOp::AndAnd | BinOp::OrOr), a, b) if lld => {
            prepare(a, env)?;
            let value = bald_script_expr::eval(a, env).map_err(|error| error.to_string())?;
            if (*op == BinOp::AndAnd && value == 0) || (*op == BinOp::OrOr && value != 0) {
                *e = Expr::Num(u64::from(value != 0));
            } else {
                prepare(b, env)?;
            }
        }
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            prepare(a, env)?;
            prepare(b, env)?;
        }
        Expr::Cond(c, a, b) => {
            prepare(c, env)?;
            let selected =
                if bald_script_expr::eval(c, env).map_err(|error| error.to_string())? != 0 {
                    a
                } else {
                    b
                };
            prepare(selected, env)?;
            *e = *selected.clone();
        }
        Expr::Chain(first, rest) => {
            prepare(first, env)?;
            for (_, child) in rest {
                prepare(child, env)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// GNU retains the written hexadecimal byte width through parentheses,
/// unary plus and ABSOLUTE, unless an operator makes it a numeric value.
pub fn lexical(
    parser: &mut bald_script_parse_state::Parser<'_>,
) -> bald_script_parse_state::Result<Option<bald_script_sections::Fill>> {
    parser.skip_ws();
    let start = parser.pos;
    let mut open = 0;
    loop {
        if parser.eat("(") {
            open += 1;
        } else if parser.eat("+") {
        } else if !parser.st.lld && parser.eat("ABSOLUTE") {
            parser.expect("(")?;
            open += 1;
        } else {
            break;
        }
    }
    let literal = parser.pos;
    let text = &parser.src[literal..];
    if text.starts_with(b"0x") || text.starts_with(b"0X") {
        let digits = text[2..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        parser.pos += 2 + digits;
        let closed = (0..open).all(|_| parser.eat(")"));
        parser.skip_ws();
        let suffix = parser
            .src
            .get(parser.pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if !parser.st.lld
            && digits > 0
            && closed
            && !parser.src.get(parser.pos).is_some_and(|b| {
                matches!(
                    b,
                    b'+' | b'-'
                        | b'*'
                        | b'/'
                        | b'%'
                        | b'<'
                        | b'>'
                        | b'&'
                        | b'|'
                        | b'^'
                        | b'='
                        | b'!'
                ) && (*b != b'/'
                    || !bald_script_parse_state::discard_trailer(&parser.src[parser.pos..]))
            })
            && parser.peek() != Some(b'?')
            && (!suffix || parser.pos > literal + 2 + digits)
        {
            let hex = &parser.src[literal + 2..literal + 2 + digits];
            let mut bytes = Vec::with_capacity(digits.div_ceil(2));
            let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
            if digits % 2 != 0 {
                bytes.push(digit(hex[0]));
            }
            bytes.extend(
                hex[digits % 2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| digit(pair[0]) * 16 + digit(pair[1])),
            );
            return Ok(Some(bald_script_sections::Fill { bytes }));
        }
    }
    parser.pos = start;
    Ok(None)
}

/// Re-evaluate GNU TYPE after the effective target and all page options are known.
/// Callers pass the same normalized page sizes used by layout. Fills deliberately
/// retain the values seen at their earlier parser phase.
pub fn resolve_types(
    sections: &mut bald_script_sections::Sections,
    max_page_size: u64,
    common_page_size: u64,
) -> bald_script_parse_state::Result<()> {
    let regions = sections.regions().to_vec();
    let aliases = sections.aliases().to_vec();
    let env = TypeEnv {
        active: RefCell::new(Vec::new()),
        lld: sections.lld,
        pages: (max_page_size, common_page_size),
        regions: &regions,
        aliases: &aliases,
    };
    sections.resolve_types(|expression| -> bald_script_parse_state::Result<u32> {
        let value = bald_script_expr::eval(expression, &env).map_err(|error| error.to_string())?;
        Ok(u32::try_from(value).map_err(|_| "section TYPE exceeds u32")?)
    })
}

/// TYPE has a later page-constant phase than FILL. Its parser preview must
/// not reject a value that final options can make valid.
pub fn type_preview(
    expression: &Expr,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max: u64,
    regions: &[MemoryRegion],
    aliases: &[(bald_script_name::Name, bald_script_name::Name)],
) -> bald_script_parse_state::Result<(u32, bool)> {
    if lld {
        let env = FillEnv {
            lld,
            pages,
            regions,
            aliases,
            active: RefCell::new(Vec::new()),
            missing_regions: None,
        };
        let value = evaluate(expression.clone(), &env)?;
        return u32::try_from(value)
            .map(|value| (value, false))
            .map_err(|_| "section TYPE exceeds u32".into());
    }
    let deferred = contains_late_values(expression);
    let env = TypeEnv {
        active: RefCell::new(Vec::new()),
        lld,
        regions,
        aliases,
        pages: (
            pages
                .0
                .unwrap_or(default_max.max(4096))
                .max(pages.1.unwrap_or(4096)),
            pages.1.unwrap_or(4096).min(pages.0.unwrap_or(u64::MAX)),
        ),
    };
    let value = bald_script_expr::eval(expression, &env)
        .map_err(|error| error.to_string().into())
        .and_then(|value| {
            u32::try_from(value)
                .map_err(|_| bald_error::Diagnostic::from("section TYPE exceeds u32"))
        });
    match value {
        Ok(value) => Ok((value, deferred)),
        Err(_) if deferred => Ok((0, true)),
        Err(error) => Err(error),
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
fn contains_late_values(e: &Expr) -> bool {
    match e {
        // GNU TYPE observes final region definitions, including redeclarations
        // and page constants reachable through any ORIGIN/LENGTH dependency.
        Expr::Constant(_) | Expr::Origin(_) | Expr::Length(_) => true,
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::DataSegmentEnd(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _)
        | Expr::Align(None, a) => contains_late_values(a),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b)
        | Expr::Align(Some(a), b) => contains_late_values(a) || contains_late_values(b),
        Expr::Cond(c, a, b) => {
            contains_late_values(c) || contains_late_values(a) || contains_late_values(b)
        }
        Expr::Chain(first, rest) => {
            contains_late_values(first) || rest.iter().any(|(_, child)| contains_late_values(child))
        }
        _ => false,
    }
}

/// TYPE reads actual region values in both personalities, unlike GNU FILL's
/// early placeholder values. The recursion guard is shared by nested regions.
struct TypeEnv<'a> {
    active: RefCell<Vec<(usize, bool)>>,
    lld: bool,
    pages: (u64, u64),
    regions: &'a [MemoryRegion],
    aliases: &'a [(bald_script_name::Name, bald_script_name::Name)],
}
impl BaseEnv for TypeEnv<'_> {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        self.pages.0
    }
    fn common_page_size(&self) -> u64 {
        self.pages.1
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.region(name, true)
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.region(name, false)
    }
}
impl TypeEnv<'_> {
    fn region(&self, name: &[u8], origin: bool) -> Option<u64> {
        let name = self
            .aliases
            .iter()
            .find(|(alias, _)| alias == name)
            .map_or(name, |(_, target)| target.as_bytes());
        let (index, region) = self
            .regions
            .iter()
            .enumerate()
            .rev()
            .find(|(_, region)| region.name == name)?;
        let key = (index, origin);
        if self.active.borrow().contains(&key) || self.active.borrow().len() >= REGION_QUERY_LIMIT {
            return None;
        }
        self.active.borrow_mut().push(key);
        let value = bald_script_expr::eval(
            if origin {
                &region.origin
            } else {
                &region.length
            },
            self,
        )
        .ok();
        self.active.borrow_mut().pop();
        value
    }
}
