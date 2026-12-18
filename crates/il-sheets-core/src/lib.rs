//! `il-sheets-core` — spreadsheet engine for the Sheets module
//! (spec §2.7, G-X2, row X-6). Real implementation (Lane L-17, 2026-11-17).
//!
//! # Scope, precisely
//!
//! - **Grid model**: [`Workbook`] → [`Sheet`] → sparse
//!   `BTreeMap<(row, col), Cell>` (0-based coordinates; A1 is `(0, 0)`).
//! - **Formula engine**: tokenizer + recursive-descent parser → AST,
//!   for numbers, strings, cell refs, ranges, `+ - * / ^`, postfix `%`
//!   (Excel-style percent: `50%` = 0.5), parentheses, comparison ops
//!   (`= <> < <= > >=`), concatenation `&`, and exactly these
//!   functions: SUM, AVERAGE, MIN, MAX, COUNT, COUNTA, IF, AND, OR,
//!   NOT, ABS, ROUND. Any other function name parses (so the formula
//!   can be stored and displayed) but evaluation returns the typed
//!   [`SheetsError::UnsupportedFunction`] from [`evaluate_formula`];
//!   inside a workbook recalculation it becomes the cell value
//!   `#NAME?` — never a silent 0.
//! - **Errors are values**: `#DIV/0!`, `#VALUE!`, `#REF!`, `#CYCLE!`
//!   (plus `#NAME?` for unsupported functions). An error operand
//!   poisons every dependent that actually reads it, with two
//!   documented exceptions: `IF` is lazy (only the taken branch is
//!   evaluated, so an error in the untaken branch does not poison),
//!   and `COUNTA` counts error cells as non-empty without propagating
//!   them. `AND`/`OR` do *not* short-circuit in this core: all of
//!   their arguments are evaluated and an error anywhere propagates.
//! - **Fill / copy** (Lane L-120, 2026-11-18): [`adjust_formula`]
//!   rewrites a formula for a `(dcol, drow)` displacement — relative
//!   reference parts shift, `$`-anchored parts do not, ranges adjust
//!   both endpoints, a sheet qualifier is never shifted (its cell
//!   parts adjust by the same rule), and string literals are never
//!   touched. A relative part shifted off the grid (column before
//!   `A`, row before `1`, or past the representable grid) turns the
//!   whole reference — or range — into the `#REF!` error literal,
//!   which parses ([`Expr::ErrorLit`]) and evaluates to
//!   `Value::Error(ERR_REF)`. [`Workbook::copy_cell`] and
//!   [`Workbook::fill_range`] apply the adjustment through
//!   [`Workbook::set_cell`], so filled cells are ordinary cells:
//!   they evaluate, join the dependency graph, and take part in
//!   cycle detection exactly like hand-entered cells. Copy
//!   overwrite semantics: a target cell takes the source's
//!   (adjusted) content, replacing whatever was there; copying an
//!   empty source therefore clears a target it lands on and touches
//!   nothing else. Non-formula cells copy verbatim. A stored
//!   formula that does not parse cannot be adjusted and copies
//!   verbatim (it evaluates to `#VALUE!` wherever it lives).
//! - **Recalculation**: a dependency graph is rebuilt from formula
//!   references on every edit (simple and deterministic; incremental
//!   graph maintenance is a named remainder). [`Workbook::set_cell`]
//!   re-evaluates only the edited cell plus its transitive dependents,
//!   in topological order, and returns the set of cells whose
//!   *effective value actually changed* — the minimal repaint set.
//!   Cycles are detected globally: every cell in a cycle gets
//!   `#CYCLE!`, and dependents of a cycle cell inherit `#CYCLE!` by
//!   ordinary error propagation.
//! - **CSV** (the Sheets half of row X-7): import and export.
//! - **XLSX emit** (Lane L-133, the rest of the Sheets half of
//!   row X-7): [`to_xlsx`] writes a minimum viable SpreadsheetML
//!   package over the shared `il-zip` writer. Charts and
//!   collaboration remain **named remainders** (neither exists in
//!   this core's model at all — there is nothing to export for
//!   them).
//! - **XLSX import** (Lane L-153, row X-7 slice 2): [`from_xlsx`]
//!   is the emitter's mirror — it reads a SpreadsheetML package
//!   through `il-zip`'s general reader and rebuilds the workbook:
//!   sheet order/names and `r:id` → worksheet parts via the
//!   workbook relationships, shared strings (rich-text runs
//!   concatenated), styles inverted through the emitter's own
//!   registry (the built-in ids emit uses + custom `numFmt`s from
//!   id 164), formulas into the model's formula representation
//!   with the file's cached value preserved verbatim. STORED and
//!   DEFLATE packages import (DEFLATE — Excel's DEFAULT output —
//!   since Lane L-155, via `il-zip`'s hand-rolled inflater);
//!   a package using any other compression method is refused
//!   with a typed error naming the entry.
//!   Whole-file failures import nothing; meaning-changing
//!   unknowns refuse typed; model-external losses (merged cells
//!   whose values all sit at the anchor, charts/drawings and
//!   other unconsumed parts, defined names, external links, data
//!   validations, conditional formatting, unmapped styles)
//!   import with named, deduplicated [`XlsxImportWarning`]s on
//!   the result. See the import section docs for the full inverse
//!   mapping and the warning/refusal taxonomy.
//! - **Rendering** (Lane L-121, 2026-11-18): a format string may
//!   be stored per cell ([`Sheet::formats`]) and [`render_value`]
//!   renders a value under it — `General`, plain and fixed-decimal
//!   numbers, thousands grouping, percent, and currency literals
//!   carried in the format string itself — returning a typed
//!   [`RenderedValue`] so an unsupported format is an honest
//!   fallback, never a silent pretend. The supported grammar is
//!   deliberately closed (see `render_value`): date/time formats
//!   are unsupported because this core has no date value, serial,
//!   or epoch in its model. Rendering is display-only; stored
//!   values and CSV export are unaffected.
//!
//! # Coercion rules (documented, Excel-leaning but strict)
//!
//! - An empty cell coerces to `0` in arithmetic, `""` in
//!   concatenation, and `false` in a logical context.
//! - Text and booleans in arithmetic are `#VALUE!` — there is no
//!   implicit string-to-number coercion (`"5" + 1` is an error, not 6).
//! - Concatenation stringifies any scalar: integers print without a
//!   decimal point, booleans as `TRUE`/`FALSE`.
//! - Comparisons: numbers compare numerically; text compares
//!   case-insensitively; across types the Excel ordering
//!   number < text < boolean applies, and equality across types is
//!   false.
//! - Aggregates over ranges ignore text/boolean/empty cells (except
//!   COUNTA, which counts every non-empty cell). AVERAGE over no
//!   numbers is `#DIV/0!`; MIN/MAX over no numbers are `0` (Excel).
//! - A reference to a sheet that does not exist is `#REF!`. A
//!   syntactically invalid formula is stored as-is and evaluates to
//!   `#VALUE!`; [`parse_formula`] surfaces the typed parse error.
//! - Floats are `f64` throughout; tests compare with an epsilon.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

/// The ZIP layer's typed errors, re-exported so consumers of
/// [`from_xlsx`] (the sheets service) can classify a package
/// refusal — above all an unsupported compression method or a
/// corrupt DEFLATE stream — without taking their own `il-zip`
/// dependency (the docs core does the same).
pub use il_zip::{InflateError, ZipError};

// ---------------------------------------------------------------------------
// Errors and error values
// ---------------------------------------------------------------------------

pub const ERR_DIV0: &str = "#DIV/0!";
pub const ERR_VALUE: &str = "#VALUE!";
pub const ERR_REF: &str = "#REF!";
pub const ERR_CYCLE: &str = "#CYCLE!";
pub const ERR_NAME: &str = "#NAME?";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SheetsError {
    #[error("invalid A1 reference: {0}")]
    InvalidRef(String),
    #[error("invalid range: {0}")]
    InvalidRange(String),
    #[error("formula parse error: {0}")]
    FormulaParse(String),
    #[error("unsupported function: {0}")]
    UnsupportedFunction(String),
    #[error("sheet not found: {0}")]
    SheetNotFound(String),
    #[error("csv error: {0}")]
    Csv(String),
}

pub type Result<T> = std::result::Result<T, SheetsError>;

// ---------------------------------------------------------------------------
// Values and cells
// ---------------------------------------------------------------------------

/// The evaluated value of a cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    Empty,
    Number(f64),
    Text(String),
    Bool(bool),
    /// One of the `ERR_*` codes, e.g. `#DIV/0!`.
    Error(String),
}

impl Value {
    pub fn is_error(&self) -> bool {
        matches!(self, Value::Error(_))
    }
    fn as_number(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            Value::Empty => Some(0.0),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Number(n) => Some(*n != 0.0),
            Value::Empty => Some(false),
            _ => None,
        }
    }
}

/// Display string for a value: used by concatenation and CSV export.
/// Integers print without a decimal point; other numbers use Rust's
/// shortest `f64` display.
pub fn value_to_string(v: &Value) -> String {
    match v {
        Value::Empty => String::new(),
        Value::Number(n) => format_number(*n),
        Value::Text(s) => s.clone(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        Value::Error(e) => e.clone(),
    }
}

pub fn format_number(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

// ---------------------------------------------------------------------------
// Number-format rendering (Lane L-121, 2026-11-18)
// ---------------------------------------------------------------------------

/// The outcome of rendering a [`Value`] under a stored number
/// format ([`render_value`]): either the format was applied, or it
/// is outside this core's supported vocabulary and the value's
/// general form is returned as an honest fallback — the caller can
/// always tell the two apart, in the spirit of
/// [`SheetsError::UnsupportedFunction`] (never silently pretend).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedValue {
    /// Rendered under the format — or, for a value whose type the
    /// format does not apply to (text, boolean, error, empty), the
    /// value's own display form, which every format leaves
    /// unchanged (see [`render_value`]).
    Formatted(String),
    /// The format string is outside the supported vocabulary;
    /// `fallback` is the value in its general form
    /// ([`value_to_string`]) and `format` echoes what was asked
    /// for, so a caller can surface the gap instead of hiding it.
    UnsupportedFormat { fallback: String, format: String },
}

impl RenderedValue {
    /// The display text either way.
    pub fn text(&self) -> &str {
        match self {
            RenderedValue::Formatted(s) => s,
            RenderedValue::UnsupportedFormat { fallback, .. } => fallback,
        }
    }
    /// True when the format was actually applied (or did not need
    /// applying — see [`render_value`]).
    pub fn is_formatted(&self) -> bool {
        matches!(self, RenderedValue::Formatted(_))
    }
}

/// A parsed numeric format pattern: literal prefix/suffix text
/// around one digit-placeholder core. This is a deliberately
/// closed grammar — exactly the classes the stored-format
/// inventory uses — not a general Excel format engine.
struct NumberFormat {
    prefix: String,
    suffix: String,
    /// `0` placeholders before the point: the minimum integer
    /// width (zero-padded).
    min_int_digits: usize,
    /// The integer part carries no `0` placeholder (`#`, `#.00`):
    /// a zero integer part is suppressed.
    suppress_zero_int: bool,
    /// A `,` inside the integer part: group thousands with `,`.
    grouping: bool,
    /// `0` placeholders after the point: fraction digits that are
    /// never trimmed.
    frac_mandatory: usize,
    /// All placeholders after the point: the rounding precision.
    frac_digits: usize,
    /// A `%` literal: the value is scaled by 100 before rendering.
    percent: bool,
}

/// Parse the supported numeric-format grammar; `None` is
/// "unsupported" and the caller falls back honestly. Supported:
///
/// - an integer part of `#`/`0` placeholders with at most one
///   grouping `,` (never first or last: a trailing `,` is Excel's
///   thousands-scaling comma, which is not supported),
/// - an optional `.` plus a fraction part of `#`/`0` placeholders,
/// - literal text around the core: `$ € £ ¥`, space, `-`, `+`,
///   `/`, `:` unquoted, any text in `"…"` quotes, and `\x`
///   backslash escapes; a `%` literal anywhere also scales,
/// - nothing else: no date/time tokens, no scientific notation,
///   no fractions, no `@` text placeholder, no `_`/`*`
///   padding/fill, no `[…]` colors/conditions, and no `;`
///   multi-section formats (none are stored; negative numbers use
///   single-section leading-minus semantics).
fn parse_number_format(fmt: &str) -> Option<NumberFormat> {
    let chars: Vec<char> = fmt.chars().collect();
    let mut prefix = String::new();
    let mut suffix = String::new();
    let mut int_part = String::new();
    let mut frac_part = String::new();
    let mut core_started = false;
    let mut core_closed = false;
    let mut in_frac = false;
    let mut percent = false;
    let mut i = 0usize;
    // Literal text goes to the prefix until the core starts, and
    // to the suffix afterwards (which also closes the core: a
    // digit placeholder after suffix text is unsupported).
    macro_rules! literal {
        ($c:expr) => {
            if core_started {
                core_closed = true;
                suffix.push($c);
            } else {
                prefix.push($c);
            }
        };
    }
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' => {
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    let lc = chars[i];
                    literal!(lc);
                    i += 1;
                }
                if !closed {
                    return None;
                }
            }
            '\\' => {
                i += 1;
                if i >= chars.len() {
                    return None;
                }
                let lc = chars[i];
                literal!(lc);
                i += 1;
            }
            '0' | '#' => {
                if core_closed {
                    return None;
                }
                core_started = true;
                if in_frac {
                    frac_part.push(c);
                } else {
                    int_part.push(c);
                }
                i += 1;
            }
            '.' => {
                if core_closed || in_frac {
                    return None;
                }
                core_started = true;
                in_frac = true;
                i += 1;
            }
            ',' => {
                if core_closed || in_frac || int_part.is_empty() {
                    return None;
                }
                int_part.push(c);
                i += 1;
            }
            '%' => {
                percent = true;
                literal!('%');
                i += 1;
            }
            '$' | '€' | '£' | '¥' | ' ' | '-' | '+' | '/' | ':' | '1'..='9' => {
                literal!(c);
                i += 1;
            }
            _ => return None,
        }
    }
    if int_part.ends_with(',') || int_part.matches(',').count() > 1 {
        return None;
    }
    let int_placeholders: String = int_part.chars().filter(|c| *c != ',').collect();
    if int_placeholders.is_empty() && frac_part.is_empty() {
        return None;
    }
    if in_frac && frac_part.is_empty() {
        return None;
    }
    Some(NumberFormat {
        prefix,
        suffix,
        min_int_digits: int_placeholders.matches('0').count(),
        suppress_zero_int: !int_placeholders.contains('0'),
        grouping: int_part.contains(','),
        frac_mandatory: frac_part.matches('0').count(),
        frac_digits: frac_part.len(),
        percent,
    })
}

fn group_thousands(int_digits: &str) -> String {
    if int_digits.len() <= 3 {
        return int_digits.to_string();
    }
    let mut out = String::new();
    for (i, c) in int_digits.chars().enumerate() {
        if i > 0 && (int_digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Render a finite-or-not number under a parsed format. Rounding
/// is half away from zero at the format's precision — the same
/// rule the `ROUND` function documents (`f64::round`, Excel).
/// Non-finite numbers have no digit rendering; they fall back to
/// the engine's general form ([`format_number`]: `NaN`, `inf`,
/// `-inf`), still as an applied-format outcome.
fn render_number_formatted(n: f64, pf: &NumberFormat) -> String {
    if !n.is_finite() {
        return format_number(n);
    }
    let scaled = if pf.percent { n * 100.0 } else { n };
    let negative = scaled.is_sign_negative() && scaled != 0.0;
    let factor = 10f64.powi(pf.frac_digits as i32);
    let rounded = (scaled.abs() * factor).round() / factor;
    let fixed = format!("{:.*}", pf.frac_digits, rounded);
    let (int_raw, frac_raw) = match fixed.split_once('.') {
        Some((a, b)) => (a, b),
        None => (fixed.as_str(), ""),
    };
    let mut int_digits = int_raw.to_string();
    while int_digits.len() < pf.min_int_digits {
        int_digits.insert(0, '0');
    }
    if pf.suppress_zero_int && rounded < 1.0 {
        int_digits = String::new();
    }
    if pf.grouping {
        int_digits = group_thousands(&int_digits);
    }
    let mut frac = frac_raw.to_string();
    while frac.len() > pf.frac_mandatory && frac.ends_with('0') {
        frac.pop();
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.push_str(&pf.prefix);
    out.push_str(&int_digits);
    if !frac.is_empty() {
        out.push('.');
        out.push_str(&frac);
    }
    out.push_str(&pf.suffix);
    out
}

/// Render `value` for display under a stored number-format string
/// (see [`Sheet::formats`]). Pure and total: no panics on any
/// value/format pair.
///
/// - Numbers render under the supported grammar documented on
///   `parse_number_format`: `General` (and an empty format) is the
///   general form ([`value_to_string`]); the stored classes are
///   plain integers (`0`), fixed decimals (`0.00`), thousands
///   grouping (`#,##0`, `#,##0.00`), percent (`0%`, `0.00%` — the
///   value is scaled by 100 and the `%` is a literal suffix), and
///   currency, whose symbol or code is a literal carried in the
///   format string itself (`$#,##0.00`, `"USD" #,##0`) — symbols
///   are never invented per-locale. Negatives take a leading
///   minus ahead of any literal prefix (single-section semantics;
///   no multi-section formats are stored). Rounding is half away
///   from zero, as `ROUND`.
/// - Date/time formats are unsupported, honestly: this core has
///   no date value, serial, or epoch anywhere in its model —
///   a date is only ever a number or a text string here — so a
///   date format returns the fallback rather than a fabricated
///   date. The same honest fallback covers every other format
///   outside the grammar above.
/// - Error values render as their code, text as itself, booleans
///   as `TRUE`/`FALSE` (the engine's display convention), and
///   empty as `""`, regardless of the format — including an
///   unsupported one.
pub fn render_value(value: &Value, format: &str) -> RenderedValue {
    let n = match value {
        Value::Error(e) => return RenderedValue::Formatted(e.clone()),
        Value::Text(s) => return RenderedValue::Formatted(s.clone()),
        Value::Bool(b) => {
            return RenderedValue::Formatted(if *b { "TRUE" } else { "FALSE" }.to_string())
        }
        Value::Empty => return RenderedValue::Formatted(String::new()),
        Value::Number(n) => *n,
    };
    let trimmed = format.trim();
    if trimmed.is_empty() || trimmed == "General" {
        return RenderedValue::Formatted(value_to_string(value));
    }
    match parse_number_format(format) {
        Some(pf) => RenderedValue::Formatted(render_number_formatted(n, &pf)),
        None => RenderedValue::UnsupportedFormat {
            fallback: value_to_string(value),
            format: format.to_string(),
        },
    }
}

/// One grid cell. A formula stores its source text plus the cached
/// value from the last recalculation (`None` until first recalc).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Cell {
    Empty,
    Number(f64),
    Text(String),
    Bool(bool),
    Formula(String, Option<Value>),
    Error(String),
}

impl Cell {
    /// The cell's effective value without any evaluation: literals are
    /// themselves; a formula is its cache (`Empty` if never computed).
    pub fn effective_value(&self) -> Value {
        match self {
            Cell::Empty => Value::Empty,
            Cell::Number(n) => Value::Number(*n),
            Cell::Text(s) => Value::Text(s.clone()),
            Cell::Bool(b) => Value::Bool(*b),
            Cell::Formula(_, cached) => cached.clone().unwrap_or(Value::Empty),
            Cell::Error(e) => Value::Error(e.clone()),
        }
    }
    /// Convenience constructor: `Cell::formula("=SUM(A1:A3)")`.
    pub fn formula(source: impl Into<String>) -> Cell {
        Cell::Formula(source.into(), None)
    }
}

// ---------------------------------------------------------------------------
// A1 references and ranges
// ---------------------------------------------------------------------------

/// A single cell reference. `row`/`col` are 0-based. The `*_abs`
/// flags record `$` markers; they are preserved on formatting, do
/// not change evaluation, and drive fill/copy adjustment: an
/// anchored part does not shift in [`adjust_formula`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct A1Ref {
    pub sheet: Option<String>,
    pub row: u32,
    pub col: u32,
    pub row_abs: bool,
    pub col_abs: bool,
}

pub fn col_to_letters(mut col: u32) -> String {
    let mut out = String::new();
    loop {
        out.push((b'A' + (col % 26) as u8) as char);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    out.chars().rev().collect()
}

pub fn letters_to_col(letters: &str) -> Result<u32> {
    if letters.is_empty() || !letters.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(SheetsError::InvalidRef(format!("bad column letters: {letters}")));
    }
    let mut col: u32 = 0;
    for c in letters.chars() {
        col = col
            .checked_mul(26)
            .and_then(|v| v.checked_add(c.to_ascii_uppercase() as u32 - 'A' as u32 + 1))
            .ok_or_else(|| SheetsError::InvalidRef(format!("column overflow: {letters}")))?;
    }
    Ok(col - 1)
}

fn sheet_needs_quotes(name: &str) -> bool {
    name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        || name.chars().next().map_or(false, |c| c.is_ascii_digit())
}

pub fn format_sheet_name(name: &str) -> String {
    if sheet_needs_quotes(name) {
        format!("'{}'", name.replace('\'', "''"))
    } else {
        name.to_string()
    }
}

/// Parse an A1 reference: `A1`, `$A$1`, `A$1`, `Sheet2!A1`,
/// `'My Sheet'!B$2`. Case-insensitive for the column letters.
pub fn parse_a1(s: &str) -> Result<A1Ref> {
    let s = s.trim();
    if s.is_empty() {
        return Err(SheetsError::InvalidRef("empty reference".into()));
    }
    let (sheet, rest) = split_sheet_prefix(s)?;
    parse_a1_body(rest, sheet)
}

fn split_sheet_prefix(s: &str) -> Result<(Option<String>, &str)> {
    if let Some(stripped) = s.strip_prefix('\'') {
        // Quoted sheet name: '' is an escaped quote; ends at ' followed by !
        let mut name = String::new();
        let mut chars = stripped.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if c == '\'' {
                if chars.peek().map_or(false, |(_, n)| *n == '\'') {
                    chars.next();
                    name.push('\'');
                } else if chars.peek().map_or(false, |(_, n)| *n == '!') {
                    return Ok((Some(name), &s[i + 3..]));
                } else {
                    return Err(SheetsError::InvalidRef(format!("bad quoted sheet name in {s}")));
                }
            } else {
                name.push(c);
            }
        }
        Err(SheetsError::InvalidRef(format!("unterminated sheet name in {s}")))
    } else if let Some(bang) = s.find('!') {
        let name = &s[..bang];
        if name.is_empty() {
            return Err(SheetsError::InvalidRef(format!("empty sheet name in {s}")));
        }
        Ok((Some(name.to_string()), &s[bang + 1..]))
    } else {
        Ok((None, s))
    }
}

fn parse_a1_body(body: &str, sheet: Option<String>) -> Result<A1Ref> {
    let b = body.as_bytes();
    let mut i = 0usize;
    let mut col_abs = false;
    let mut row_abs = false;
    if i < b.len() && b[i] == b'$' {
        col_abs = true;
        i += 1;
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == start {
        return Err(SheetsError::InvalidRef(format!("missing column letters in {body}")));
    }
    let col = letters_to_col(&body[start..i])?;
    if i < b.len() && b[i] == b'$' {
        row_abs = true;
        i += 1;
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == start || i != b.len() {
        return Err(SheetsError::InvalidRef(format!("missing/invalid row digits in {body}")));
    }
    let row1: u32 = body[start..i]
        .parse()
        .map_err(|_| SheetsError::InvalidRef(format!("row out of range in {body}")))?;
    if row1 == 0 {
        return Err(SheetsError::InvalidRef("row 0 does not exist in A1 notation".into()));
    }
    Ok(A1Ref { sheet, row: row1 - 1, col, row_abs, col_abs })
}

/// Format a reference back to canonical A1 text (round-trips with
/// [`parse_a1`]).
pub fn format_a1(r: &A1Ref) -> String {
    let mut out = String::new();
    if let Some(sheet) = &r.sheet {
        out.push_str(&format_sheet_name(sheet));
        out.push('!');
    }
    if r.col_abs {
        out.push('$');
    }
    out.push_str(&col_to_letters(r.col));
    if r.row_abs {
        out.push('$');
    }
    out.push_str(&(r.row + 1).to_string());
    out
}

impl std::fmt::Display for A1Ref {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", format_a1(self))
    }
}

/// A rectangular range `A1:B9`, optionally sheet-qualified
/// (`Sheet2!A1:B9`). Corners are normalized so start <= end. The
/// `*_abs` flags record each corner's `$` markers (the flag follows
/// the coordinate it was written on when corners are normalized);
/// they exist so fill/copy adjustment ([`adjust_formula`]) can
/// shift each endpoint by the anchor rule and so a range renders
/// back with its anchors intact. They default to `false` for
/// ranges deserialized from data written before they existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeRef {
    pub sheet: Option<String>,
    pub start_row: u32,
    pub start_col: u32,
    pub end_row: u32,
    pub end_col: u32,
    #[serde(default)]
    pub start_row_abs: bool,
    #[serde(default)]
    pub start_col_abs: bool,
    #[serde(default)]
    pub end_row_abs: bool,
    #[serde(default)]
    pub end_col_abs: bool,
}

/// Build a normalized range from two corner references; each
/// corner's `$` flags follow its coordinates into the corner that
/// coordinate ends up in. On a tie (both corners on the same row
/// or column — a degenerate range, or two corners that adjustment
/// shifted onto one line) the start corner keeps `a`'s flag and
/// the end corner keeps `b`'s, so no corner's anchor is lost.
fn range_from_corners(sheet: Option<String>, a: &A1Ref, b: &A1Ref) -> RangeRef {
    RangeRef {
        sheet,
        start_row: a.row.min(b.row),
        start_col: a.col.min(b.col),
        end_row: a.row.max(b.row),
        end_col: a.col.max(b.col),
        start_row_abs: if a.row < b.row { a.row_abs } else if b.row < a.row { b.row_abs } else { a.row_abs },
        start_col_abs: if a.col < b.col { a.col_abs } else if b.col < a.col { b.col_abs } else { a.col_abs },
        end_row_abs: if a.row > b.row { a.row_abs } else if b.row > a.row { b.row_abs } else { b.row_abs },
        end_col_abs: if a.col > b.col { a.col_abs } else if b.col > a.col { b.col_abs } else { b.col_abs },
    }
}

/// Format a range back to canonical A1 text (round-trips with
/// [`parse_range`]), anchors included.
pub fn format_range(rg: &RangeRef) -> String {
    let start = A1Ref {
        sheet: rg.sheet.clone(),
        row: rg.start_row,
        col: rg.start_col,
        row_abs: rg.start_row_abs,
        col_abs: rg.start_col_abs,
    };
    let end = A1Ref {
        sheet: None,
        row: rg.end_row,
        col: rg.end_col,
        row_abs: rg.end_row_abs,
        col_abs: rg.end_col_abs,
    };
    format!("{}:{}", format_a1(&start), format_a1(&end))
}

pub fn parse_range(s: &str) -> Result<RangeRef> {
    let s = s.trim();
    let (sheet, rest) = match split_sheet_prefix(s) {
        Ok(v) => v,
        Err(e) => return Err(SheetsError::InvalidRange(e.to_string())),
    };
    let (a, b) = match rest.split_once(':') {
        Some((a, b)) => (a, b),
        None => (rest, rest),
    };
    let ra = parse_a1_body(a, None).map_err(|e| SheetsError::InvalidRange(e.to_string()))?;
    let rb = parse_a1_body(b, None).map_err(|e| SheetsError::InvalidRange(e.to_string()))?;
    Ok(range_from_corners(sheet, &ra, &rb))
}

impl RangeRef {
    pub fn iter_coords(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        (self.start_row..=self.end_row)
            .flat_map(move |r| (self.start_col..=self.end_col).map(move |c| (r, c)))
    }
}

/// A fully-qualified cell address: the unit of change sets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CellAddr {
    pub sheet: String,
    pub row: u32,
    pub col: u32,
}

impl CellAddr {
    pub fn a1(&self) -> String {
        format_a1(&A1Ref {
            sheet: Some(self.sheet.clone()),
            row: self.row,
            col: self.col,
            row_abs: false,
            col_abs: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Grid model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sheet {
    pub name: String,
    /// Sparse grid, keyed by 0-based `(row, col)`.
    pub cells: BTreeMap<(u32, u32), Cell>,
    /// Display-layer number-format strings per cell, rendered by
    /// [`render_value`] / [`Sheet::display_value`] (Lane L-121).
    /// Rendering is a read path only: it never changes the stored
    /// value or CSV export.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub formats: BTreeMap<(u32, u32), String>,
}

impl Sheet {
    pub fn new(name: impl Into<String>) -> Sheet {
        Sheet { name: name.into(), cells: BTreeMap::new(), formats: BTreeMap::new() }
    }
    pub fn get(&self, row: u32, col: u32) -> Option<&Cell> {
        self.cells.get(&(row, col))
    }
    pub fn value(&self, row: u32, col: u32) -> Value {
        self.get(row, col).map(|c| c.effective_value()).unwrap_or(Value::Empty)
    }
    pub fn set_format(&mut self, row: u32, col: u32, format: impl Into<String>) {
        self.formats.insert((row, col), format.into());
    }
    pub fn format_of(&self, row: u32, col: u32) -> Option<&str> {
        self.formats.get(&(row, col)).map(|s| s.as_str())
    }
    /// The cell's display string: its effective value rendered
    /// under its stored format via [`render_value`], or in its
    /// general form ([`value_to_string`]) when no format is
    /// stored. This is a read path only — the stored value and
    /// CSV export are never affected by rendering.
    pub fn display_value(&self, row: u32, col: u32) -> RenderedValue {
        let v = self.value(row, col);
        match self.format_of(row, col) {
            Some(f) => render_value(&v, f),
            None => RenderedValue::Formatted(value_to_string(&v)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Workbook {
    pub sheets: Vec<Sheet>,
}

impl Workbook {
    pub fn new() -> Workbook {
        Workbook { sheets: vec![Sheet::new("Sheet1")] }
    }
    pub fn add_sheet(&mut self, name: impl Into<String>) -> usize {
        self.sheets.push(Sheet::new(name));
        self.sheets.len() - 1
    }
    pub fn sheet(&self, name: &str) -> Option<&Sheet> {
        self.sheets.iter().find(|s| s.name == name)
    }
    pub fn sheet_mut(&mut self, name: &str) -> Option<&mut Sheet> {
        self.sheets.iter_mut().find(|s| s.name == name)
    }
    pub fn value(&self, sheet: &str, row: u32, col: u32) -> Value {
        self.sheet(sheet).map(|s| s.value(row, col)).unwrap_or(Value::Empty)
    }

    /// One cell's display string, rendered under its stored
    /// format (see [`Sheet::display_value`]). A missing sheet
    /// renders as the empty cell's general form.
    pub fn display_value(&self, sheet: &str, row: u32, col: u32) -> RenderedValue {
        match self.sheet(sheet) {
            Some(s) => s.display_value(row, col),
            None => RenderedValue::Formatted(String::new()),
        }
    }

    /// Set (or clear, with `Cell::Empty`) one cell and incrementally
    /// recalculate. Returns the set of cells whose effective value
    /// actually changed, including the edited cell itself when its
    /// value changed — the minimal repaint set for a service/UI.
    pub fn set_cell(&mut self, sheet: &str, row: u32, col: u32, cell: Cell) -> Result<BTreeSet<CellAddr>> {
        if self.sheet(sheet).is_none() {
            return Err(SheetsError::SheetNotFound(sheet.to_string()));
        }
        let old = self.snapshot_values();
        {
            let sh = self.sheet_mut(sheet).unwrap();
            if matches!(cell, Cell::Empty) {
                sh.cells.remove(&(row, col));
            } else {
                sh.cells.insert((row, col), cell);
            }
        }
        let edited = CellAddr { sheet: sheet.to_string(), row, col };
        let mut affected: BTreeSet<CellAddr> = self.transitive_dependents(&edited);
        affected.insert(edited);
        Ok(self.recalc_affected(&affected, &old))
    }

    /// The cell a copy of `source` becomes at displacement
    /// `(dcol, drow)` from its origin: a formula is rewritten by
    /// [`adjust_formula`] (a stored formula that does not parse
    /// copies verbatim — it evaluates to `#VALUE!` wherever it
    /// lives); every other cell, empty included, copies verbatim.
    fn copied_cell(source: &Cell, dcol: i64, drow: i64) -> Cell {
        match source {
            Cell::Formula(src, _) => match adjust_formula(src, dcol, drow) {
                Ok(adjusted) => Cell::formula(adjusted),
                Err(_) => Cell::formula(src.clone()),
            },
            other => other.clone(),
        }
    }

    /// Copy one cell to another cell on the same sheet, adjusting a
    /// formula source by the displacement between the two (see
    /// [`adjust_formula`]). The write goes through
    /// [`Workbook::set_cell`], so the copied cell is a first-class
    /// cell: it evaluates, joins the dependency graph, and takes
    /// part in cycle detection like any hand-entered cell.
    /// Overwrite semantics: the target takes the source's
    /// (adjusted) content, replacing whatever was there — copying
    /// an empty source clears the target. Returns the changed set,
    /// with the same semantics as [`Workbook::set_cell`].
    pub fn copy_cell(
        &mut self,
        sheet: &str,
        from: (u32, u32),
        to: (u32, u32),
    ) -> Result<BTreeSet<CellAddr>> {
        let source = match self.sheet(sheet) {
            Some(sh) => sh.get(from.0, from.1).cloned().unwrap_or(Cell::Empty),
            None => return Err(SheetsError::SheetNotFound(sheet.to_string())),
        };
        let cell = Self::copied_cell(&source, to.1 as i64 - from.1 as i64, to.0 as i64 - from.0 as i64);
        self.set_cell(sheet, to.0, to.1, cell)
    }

    /// Fill one source cell across a rectangular target range on
    /// the same sheet — the classic fill gesture. `target_start`
    /// and `target_end` are `(row, col)` corners in either order
    /// (they are normalized); every target cell receives the source
    /// adjusted by its own displacement from the source, exactly as
    /// if copied there individually with [`Workbook::copy_cell`],
    /// and the source is snapshotted before any write, so a target
    /// range that includes the source cell is safe. Each write goes
    /// through [`Workbook::set_cell`]. Returns the union of the
    /// per-cell changed sets.
    pub fn fill_range(
        &mut self,
        sheet: &str,
        from: (u32, u32),
        target_start: (u32, u32),
        target_end: (u32, u32),
    ) -> Result<BTreeSet<CellAddr>> {
        let source = match self.sheet(sheet) {
            Some(sh) => sh.get(from.0, from.1).cloned().unwrap_or(Cell::Empty),
            None => return Err(SheetsError::SheetNotFound(sheet.to_string())),
        };
        let (r0, r1) = (target_start.0.min(target_end.0), target_start.0.max(target_end.0));
        let (c0, c1) = (target_start.1.min(target_end.1), target_start.1.max(target_end.1));
        let mut changed = BTreeSet::new();
        for row in r0..=r1 {
            for col in c0..=c1 {
                let cell = Self::copied_cell(&source, col as i64 - from.1 as i64, row as i64 - from.0 as i64);
                changed.extend(self.set_cell(sheet, row, col, cell)?);
            }
        }
        Ok(changed)
    }

    /// Recalculate every formula cell. Returns the changed set, with
    /// the same semantics as [`Workbook::set_cell`].
    pub fn recalc_all(&mut self) -> BTreeSet<CellAddr> {
        let old = self.snapshot_values();
        let all: BTreeSet<CellAddr> = self
            .sheets
            .iter()
            .flat_map(|s| {
                s.cells.iter().filter(|(_, c)| matches!(c, Cell::Formula(..))).map(move |(k, _)| {
                    CellAddr { sheet: s.name.clone(), row: k.0, col: k.1 }
                })
            })
            .collect();
        self.recalc_affected(&all, &old)
    }

    fn snapshot_values(&self) -> HashMap<CellAddr, Value> {
        let mut out = HashMap::new();
        for s in &self.sheets {
            for (k, c) in &s.cells {
                out.insert(CellAddr { sheet: s.name.clone(), row: k.0, col: k.1 }, c.effective_value());
            }
        }
        out
    }

    /// Direct dependencies of one formula cell (empty for non-formulas).
    fn dependencies_of(&self, addr: &CellAddr) -> BTreeSet<CellAddr> {
        let mut out = BTreeSet::new();
        let cell = match self.sheet(&addr.sheet).and_then(|s| s.get(addr.row, addr.col)) {
            Some(c) => c.clone(),
            None => return out,
        };
        if let Cell::Formula(src, _) = cell {
            if let Ok(expr) = parse_formula(&src) {
                collect_deps(&expr, &addr.sheet, &mut out);
            }
        }
        out
    }

    fn all_formula_addrs(&self) -> BTreeSet<CellAddr> {
        self.sheets
            .iter()
            .flat_map(|s| {
                s.cells.iter().filter(|(_, c)| matches!(c, Cell::Formula(..))).map(move |(k, _)| {
                    CellAddr { sheet: s.name.clone(), row: k.0, col: k.1 }
                })
            })
            .collect()
    }

    /// Cells that transitively depend on `addr` (reverse graph walk).
    fn transitive_dependents(&self, addr: &CellAddr) -> BTreeSet<CellAddr> {
        // Build reverse edges once: dependency -> its dependents.
        let mut reverse: HashMap<CellAddr, BTreeSet<CellAddr>> = HashMap::new();
        for f in self.all_formula_addrs() {
            for dep in self.dependencies_of(&f) {
                reverse.entry(dep).or_default().insert(f.clone());
            }
        }
        let mut out = BTreeSet::new();
        let mut stack = vec![addr.clone()];
        while let Some(cur) = stack.pop() {
            if let Some(deps) = reverse.get(&cur) {
                for d in deps {
                    if out.insert(d.clone()) {
                        stack.push(d.clone());
                    }
                }
            }
        }
        out
    }

    /// Formula cells that sit on a dependency cycle (global check).
    fn cycle_members(&self) -> HashSet<CellAddr> {
        let formulas = self.all_formula_addrs();
        let deps: HashMap<CellAddr, BTreeSet<CellAddr>> =
            formulas.iter().map(|f| (f.clone(), self.dependencies_of(f))).collect();
        let mut in_cycle = HashSet::new();
        // A node is in a cycle iff it can reach itself.
        for f in &formulas {
            let mut seen = HashSet::new();
            let mut stack: Vec<CellAddr> = deps.get(f).cloned().unwrap_or_default().into_iter().collect();
            while let Some(cur) = stack.pop() {
                if &cur == f {
                    in_cycle.insert(f.clone());
                    break;
                }
                if seen.insert(cur.clone()) {
                    if let Some(next) = deps.get(&cur) {
                        stack.extend(next.iter().cloned());
                    }
                }
            }
        }
        in_cycle
    }

    fn recalc_affected(
        &mut self,
        affected: &BTreeSet<CellAddr>,
        old: &HashMap<CellAddr, Value>,
    ) -> BTreeSet<CellAddr> {
        let cycles = self.cycle_members();
        // Topological order over the affected formula cells: a cell is
        // evaluated only after the affected cells it depends on.
        let formulas: BTreeSet<CellAddr> = affected
            .iter()
            .filter(|a| {
                self.sheet(&a.sheet)
                    .and_then(|s| s.get(a.row, a.col))
                    .map_or(false, |c| matches!(c, Cell::Formula(..)))
            })
            .cloned()
            .collect();
        let mut order: Vec<CellAddr> = Vec::new();
        let mut state: HashMap<CellAddr, u8> = HashMap::new(); // 1 = in stack, 2 = done
        fn visit(
            node: &CellAddr,
            formulas: &BTreeSet<CellAddr>,
            deps_of: &dyn Fn(&CellAddr) -> BTreeSet<CellAddr>,
            state: &mut HashMap<CellAddr, u8>,
            order: &mut Vec<CellAddr>,
        ) {
            match state.get(node).copied().unwrap_or(0) {
                2 => return,
                1 => return, // cycle edge: handled by the cycle pass
                _ => {}
            }
            state.insert(node.clone(), 1);
            for dep in deps_of(node) {
                if formulas.contains(&dep) {
                    visit(&dep, formulas, deps_of, state, order);
                }
            }
            state.insert(node.clone(), 2);
            order.push(node.clone());
        }
        for f in &formulas {
            let deps_of = |a: &CellAddr| self.dependencies_of(a);
            visit(f, &formulas, &deps_of, &mut state, &mut order);
        }
        // Evaluate in dependency order, writing caches as we go so
        // dependents read fresh values.
        for addr in &order {
            let value = if cycles.contains(addr) {
                Value::Error(ERR_CYCLE.to_string())
            } else {
                let src = match self.sheet(&addr.sheet).and_then(|s| s.get(addr.row, addr.col)) {
                    Some(Cell::Formula(src, _)) => src.clone(),
                    _ => continue,
                };
                match evaluate_formula(self, &addr.sheet, &src) {
                    Ok(v) => v,
                    Err(SheetsError::UnsupportedFunction(_)) => Value::Error(ERR_NAME.to_string()),
                    Err(_) => Value::Error(ERR_VALUE.to_string()),
                }
            };
            if let Some(sh) = self.sheet_mut(&addr.sheet) {
                if let Some(Cell::Formula(_, cached)) = sh.cells.get_mut(&(addr.row, addr.col)) {
                    *cached = Some(value);
                }
            }
        }
        // Changed = effective value differs from the pre-edit snapshot.
        let mut changed = BTreeSet::new();
        for addr in affected {
            let now = self.value(&addr.sheet, addr.row, addr.col);
            let before = old.get(addr).cloned().unwrap_or(Value::Empty);
            if !values_equal(&before, &now) {
                changed.insert(addr.clone());
            }
        }
        changed
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => (x - y).abs() < 1e-12,
        _ => a == b,
    }
}

fn collect_deps(expr: &Expr, current_sheet: &str, out: &mut BTreeSet<CellAddr>) {
    match expr {
        Expr::Cell(r) => {
            out.insert(CellAddr {
                sheet: r.sheet.clone().unwrap_or_else(|| current_sheet.to_string()),
                row: r.row,
                col: r.col,
            });
        }
        Expr::Range(rg) => {
            let sheet = rg.sheet.clone().unwrap_or_else(|| current_sheet.to_string());
            for (row, col) in rg.iter_coords() {
                out.insert(CellAddr { sheet: sheet.clone(), row, col });
            }
        }
        Expr::Unary(_, e) => collect_deps(e, current_sheet, out),
        Expr::Binary(_, l, r) => {
            collect_deps(l, current_sheet, out);
            collect_deps(r, current_sheet, out);
        }
        Expr::Call(_, args) | Expr::UnsupportedCall(_, args) => {
            for a in args {
                collect_deps(a, current_sheet, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Formula AST, tokenizer, parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Number(f64),
    Str(String),
    Bool(bool),
    /// An error literal written in the formula itself (`#REF!`,
    /// `#DIV/0!`, … — one of the `ERR_*` codes). Evaluates to
    /// `Value::Error` with that code. This is the form fill/copy
    /// adjustment produces for a reference shifted off the grid.
    ErrorLit(String),
    Cell(A1Ref),
    Range(RangeRef),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    /// One of the supported functions (uppercased name).
    Call(String, Vec<Expr>),
    /// Any other function name: parses, fails typed at evaluate time.
    UnsupportedCall(String, Vec<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Percent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

pub const SUPPORTED_FUNCTIONS: &[&str] = &[
    "SUM", "AVERAGE", "MIN", "MAX", "COUNT", "COUNTA", "IF", "AND", "OR", "NOT", "ABS", "ROUND",
];

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    /// Bare word: function name, boolean literal, sheet name, or the
    /// letters of a cell reference (disambiguated by the parser).
    Ident(String),
    /// `'Quoted Sheet'` — only meaningful directly before `!`.
    QuotedSheet(String),
    /// An error literal (`#REF!` etc.) — carries the `ERR_*` code.
    ErrorLit(String),
    CellRef(A1Ref),
    Plus,
    Minus,
    Star,
    Slash,
    Caret,
    Percent,
    Amp,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    Comma,
    Colon,
    Bang,
    Eof,
}

fn looks_like_cell_ref(word: &str) -> bool {
    // $? letters $? digits, nothing else.
    let b = word.as_bytes();
    let mut i = 0;
    if i < b.len() && b[i] == b'$' {
        i += 1;
    }
    let ls = i;
    while i < b.len() && b[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == ls || i - ls > 7 {
        return false;
    }
    if i < b.len() && b[i] == b'$' {
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > ds && i == b.len()
}

fn tokenize(src: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '0'..='9' | '.' => {
                let start = i;
                let mut seen_dot = false;
                while i < chars.len()
                    && (chars[i].is_ascii_digit() || (chars[i] == '.' && !seen_dot))
                {
                    if chars[i] == '.' {
                        seen_dot = true;
                    }
                    i += 1;
                }
                // Exponent.
                if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                    let mut j = i + 1;
                    if j < chars.len() && (chars[j] == '+' || chars[j] == '-') {
                        j += 1;
                    }
                    if j < chars.len() && chars[j].is_ascii_digit() {
                        while j < chars.len() && chars[j].is_ascii_digit() {
                            j += 1;
                        }
                        i = j;
                    }
                }
                let text: String = chars[start..i].iter().collect();
                let n: f64 = text
                    .parse()
                    .map_err(|_| SheetsError::FormulaParse(format!("bad number {text}")))?;
                toks.push(Tok::Num(n));
            }
            '"' => {
                i += 1;
                let mut s = String::new();
                loop {
                    if i >= chars.len() {
                        return Err(SheetsError::FormulaParse("unterminated string".into()));
                    }
                    if chars[i] == '"' {
                        if i + 1 < chars.len() && chars[i + 1] == '"' {
                            s.push('"');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        s.push(chars[i]);
                        i += 1;
                    }
                }
                toks.push(Tok::Str(s));
            }
            '\'' => {
                i += 1;
                let mut s = String::new();
                loop {
                    if i >= chars.len() {
                        return Err(SheetsError::FormulaParse("unterminated quoted name".into()));
                    }
                    if chars[i] == '\'' {
                        if i + 1 < chars.len() && chars[i + 1] == '\'' {
                            s.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        s.push(chars[i]);
                        i += 1;
                    }
                }
                toks.push(Tok::QuotedSheet(s));
            }
            '#' => {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '/') {
                    i += 1;
                }
                if i < chars.len() && (chars[i] == '!' || chars[i] == '?') {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let upper = text.to_ascii_uppercase();
                if [ERR_DIV0, ERR_VALUE, ERR_REF, ERR_CYCLE, ERR_NAME].contains(&upper.as_str()) {
                    toks.push(Tok::ErrorLit(upper));
                } else {
                    return Err(SheetsError::FormulaParse(format!("unknown error literal {text}")));
                }
            }
            '$' | 'A'..='Z' | 'a'..='z' | '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '$' || chars[i] == '_' || chars[i] == '.')
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                // A word directly before `!` is a sheet name, even if
                // it looks like a cell ref (`Sheet2!A1`).
                if i < chars.len() && chars[i] == '!' {
                    toks.push(Tok::Ident(word));
                } else if looks_like_cell_ref(&word) {
                    let r = parse_a1_body(&word, None)
                        .map_err(|e| SheetsError::FormulaParse(e.to_string()))?;
                    toks.push(Tok::CellRef(r));
                } else {
                    toks.push(Tok::Ident(word));
                }
            }
            '+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            '-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            '*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            '/' => {
                toks.push(Tok::Slash);
                i += 1;
            }
            '^' => {
                toks.push(Tok::Caret);
                i += 1;
            }
            '%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            '&' => {
                toks.push(Tok::Amp);
                i += 1;
            }
            '=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            '<' => {
                if i + 1 < chars.len() && chars[i + 1] == '>' {
                    toks.push(Tok::Ne);
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Le);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    toks.push(Tok::Ge);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            ':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            '!' => {
                toks.push(Tok::Bang);
                i += 1;
            }
            _ => return Err(SheetsError::FormulaParse(format!("unexpected character {c:?}"))),
        }
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }
    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, t: &Tok) -> Result<()> {
        if self.peek() == t {
            self.next();
            Ok(())
        } else {
            Err(SheetsError::FormulaParse(format!("expected {t:?}, found {:?}", self.peek())))
        }
    }

    // comparison -> concat (compop concat)*
    fn parse_expr(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                Tok::Eq => BinOp::Eq,
                Tok::Ne => BinOp::Ne,
                Tok::Lt => BinOp::Lt,
                Tok::Le => BinOp::Le,
                Tok::Gt => BinOp::Gt,
                Tok::Ge => BinOp::Ge,
                _ => break,
            };
            self.next();
            let rhs = self.parse_concat()?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_concat(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_additive()?;
        while *self.peek() == Tok::Amp {
            self.next();
            let rhs = self.parse_additive()?;
            lhs = Expr::Binary(BinOp::Concat, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Tok::Plus => BinOp::Add,
                Tok::Minus => BinOp::Sub,
                _ => break,
            };
            self.next();
            let rhs = self.parse_multiplicative()?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Tok::Star => BinOp::Mul,
                Tok::Slash => BinOp::Div,
                _ => break,
            };
            self.next();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        match self.peek() {
            Tok::Minus => {
                self.next();
                Ok(Expr::Unary(UnOp::Neg, Box::new(self.parse_unary()?)))
            }
            Tok::Plus => {
                self.next();
                self.parse_unary()
            }
            _ => self.parse_power(),
        }
    }

    fn parse_power(&mut self) -> Result<Expr> {
        let base = self.parse_postfix()?;
        if *self.peek() == Tok::Caret {
            self.next();
            // Right-associative; exponent may carry a unary sign.
            let exp = self.parse_unary()?;
            return Ok(Expr::Binary(BinOp::Pow, Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut e = self.parse_primary()?;
        while *self.peek() == Tok::Percent {
            self.next();
            e = Expr::Unary(UnOp::Percent, Box::new(e));
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.next() {
            Tok::Num(n) => Ok(Expr::Number(n)),
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::ErrorLit(code) => Ok(Expr::ErrorLit(code)),
            Tok::LParen => {
                let e = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            Tok::QuotedSheet(name) => {
                self.expect(&Tok::Bang)?;
                self.parse_ref_tail(Some(name))
            }
            Tok::Ident(word) => {
                if *self.peek() == Tok::Bang {
                    self.next();
                    return self.parse_ref_tail(Some(word));
                }
                if *self.peek() == Tok::LParen {
                    self.next();
                    let mut args = Vec::new();
                    if *self.peek() != Tok::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if *self.peek() == Tok::Comma {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    let upper = word.to_ascii_uppercase();
                    return Ok(if SUPPORTED_FUNCTIONS.contains(&upper.as_str()) {
                        Expr::Call(upper, args)
                    } else {
                        Expr::UnsupportedCall(upper, args)
                    });
                }
                match word.to_ascii_uppercase().as_str() {
                    "TRUE" => Ok(Expr::Bool(true)),
                    "FALSE" => Ok(Expr::Bool(false)),
                    _ => Err(SheetsError::FormulaParse(format!("unknown name {word}"))),
                }
            }
            Tok::CellRef(r) => self.maybe_range(Expr::Cell(r)),
            t => Err(SheetsError::FormulaParse(format!("unexpected token {t:?}"))),
        }
    }

    /// After `Sheet!`: a cell ref, possibly the start of a range.
    fn parse_ref_tail(&mut self, sheet: Option<String>) -> Result<Expr> {
        match self.next() {
            Tok::CellRef(mut r) => {
                r.sheet = sheet;
                self.maybe_range(Expr::Cell(r))
            }
            t => Err(SheetsError::FormulaParse(format!("expected cell ref after sheet prefix, found {t:?}"))),
        }
    }

    fn maybe_range(&mut self, first: Expr) -> Result<Expr> {
        if *self.peek() != Tok::Colon {
            return Ok(first);
        }
        let start = match &first {
            Expr::Cell(r) => r.clone(),
            _ => return Ok(first),
        };
        self.next(); // consume ':'
        // Range end may carry its own sheet prefix (rare); it must
        // match, and the start's sheet wins.
        let mut sheet = start.sheet.clone();
        match self.peek().clone() {
            Tok::Ident(w) => {
                // Look ahead: Ident '!' CellRef — treat as the end's sheet.
                let saved = self.pos;
                self.next();
                if *self.peek() == Tok::Bang {
                    self.next();
                    sheet = Some(w);
                } else {
                    self.pos = saved;
                }
            }
            Tok::QuotedSheet(name) => {
                let saved = self.pos;
                self.next();
                if *self.peek() == Tok::Bang {
                    self.next();
                    sheet = Some(name);
                } else {
                    self.pos = saved;
                }
            }
            _ => {}
        }
        match self.next() {
            Tok::CellRef(end) => Ok(Expr::Range(range_from_corners(sheet, &start, &end))),
            t => Err(SheetsError::FormulaParse(format!("expected range end, found {t:?}"))),
        }
    }
}

/// Parse a formula. A leading `=` is optional and stripped.
pub fn parse_formula(src: &str) -> Result<Expr> {
    let body = src.strip_prefix('=').unwrap_or(src);
    let toks = tokenize(body)?;
    let mut p = Parser { toks, pos: 0 };
    let expr = p.parse_expr()?;
    if *p.peek() != Tok::Eof {
        return Err(SheetsError::FormulaParse(format!("trailing input at {:?}", p.peek())));
    }
    Ok(expr)
}

// ---------------------------------------------------------------------------
// Fill / copy: reference adjustment and formula rendering
// ---------------------------------------------------------------------------

/// Binding strength of an expression node, used by the renderer to
/// parenthesize only where re-parsing would change the grouping.
/// Mirrors the parser's grammar levels (comparison loosest).
fn expr_prec(e: &Expr) -> u8 {
    match e {
        Expr::Binary(op, ..) => match op {
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 10,
            BinOp::Concat => 20,
            BinOp::Add | BinOp::Sub => 30,
            BinOp::Mul | BinOp::Div => 40,
            BinOp::Pow => 60,
        },
        Expr::Unary(UnOp::Neg, _) => 50,
        Expr::Unary(UnOp::Percent, _) => 70,
        _ => 100,
    }
}

fn binop_str(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Pow => "^",
        BinOp::Concat => "&",
        BinOp::Eq => "=",
        BinOp::Ne => "<>",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
    }
}

/// Render an expression back to formula text (without the leading
/// `=`). References render through [`format_a1`] / [`format_range`]
/// — the same renderers the rest of the core uses — string literals
/// are re-escaped with the tokenizer's `""` convention, and
/// parentheses are emitted only where the parser's precedence and
/// associativity require them to preserve the grouping, so a
/// canonical input renders back byte-identically.
pub fn render_formula(expr: &Expr) -> String {
    match expr {
        Expr::Number(n) => format_number(*n),
        Expr::Str(s) => format!("\"{}\"", s.replace('"', "\"\"")),
        Expr::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        Expr::ErrorLit(code) => code.clone(),
        Expr::Cell(r) => format_a1(r),
        Expr::Range(rg) => format_range(rg),
        Expr::Unary(UnOp::Neg, inner) => {
            let s = render_formula(inner);
            // The unary operand is parsed at unary level, which
            // admits a power expression bare (`-2^2` is `-(2^2)`);
            // any other binary operand needs parentheses.
            if matches!(inner.as_ref(), Expr::Binary(op, ..) if *op != BinOp::Pow) {
                format!("-({s})")
            } else {
                format!("-{s}")
            }
        }
        Expr::Unary(UnOp::Percent, inner) => {
            let s = render_formula(inner);
            // Postfix `%` binds to a primary (or to another `%`), so
            // only atoms and nested percents stay bare.
            if expr_prec(inner) >= 70 {
                format!("{s}%")
            } else {
                format!("({s})%")
            }
        }
        Expr::Binary(op, l, r) => {
            let p = expr_prec(expr);
            let ls = render_binary_child(l, p, true, *op);
            let rs = render_binary_child(r, p, false, *op);
            format!("{ls}{}{rs}", binop_str(*op))
        }
        Expr::Call(name, args) | Expr::UnsupportedCall(name, args) => {
            let parts: Vec<String> = args.iter().map(render_formula).collect();
            format!("{}({})", name, parts.join(","))
        }
    }
}

fn render_binary_child(child: &Expr, parent_prec: u8, is_left: bool, parent_op: BinOp) -> String {
    let cp = expr_prec(child);
    let need_parens = if parent_op == BinOp::Pow {
        // `^` is right-associative and its exponent is parsed at
        // unary level, so a nested `^` or a signed exponent on the
        // right stays bare (`2^3^2`, `2^-1`).
        if is_left {
            cp <= parent_prec
        } else {
            cp < parent_prec && !matches!(child, Expr::Unary(UnOp::Neg, _))
        }
    } else if is_left {
        cp < parent_prec
    } else {
        cp <= parent_prec
    };
    if need_parens {
        format!("({})", render_formula(child))
    } else {
        render_formula(child)
    }
}

/// Shift one coordinate by `delta` unless it is `$`-anchored.
/// `None` means the shifted coordinate fell off the grid.
fn shifted_coord(coord: u32, abs: bool, delta: i64) -> Option<u32> {
    if abs {
        return Some(coord);
    }
    let v = coord as i128 + delta as i128;
    if v < 0 || v > u32::MAX as i128 {
        None
    } else {
        Some(v as u32)
    }
}

/// Adjust one cell reference; `None` means a relative part shifted
/// off the grid and the reference is destroyed. The sheet qualifier
/// is carried over untouched — a sheet name never shifts.
fn adjust_a1(r: &A1Ref, dcol: i64, drow: i64) -> Option<A1Ref> {
    Some(A1Ref {
        sheet: r.sheet.clone(),
        row: shifted_coord(r.row, r.row_abs, drow)?,
        col: shifted_coord(r.col, r.col_abs, dcol)?,
        row_abs: r.row_abs,
        col_abs: r.col_abs,
    })
}

fn adjust_expr(expr: &mut Expr, dcol: i64, drow: i64) {
    match expr {
        Expr::Cell(r) => match adjust_a1(r, dcol, drow) {
            Some(nr) => *r = nr,
            None => *expr = Expr::ErrorLit(ERR_REF.to_string()),
        },
        Expr::Range(rg) => {
            let start = A1Ref {
                sheet: rg.sheet.clone(),
                row: rg.start_row,
                col: rg.start_col,
                row_abs: rg.start_row_abs,
                col_abs: rg.start_col_abs,
            };
            let end = A1Ref {
                sheet: None,
                row: rg.end_row,
                col: rg.end_col,
                row_abs: rg.end_row_abs,
                col_abs: rg.end_col_abs,
            };
            match (adjust_a1(&start, dcol, drow), adjust_a1(&end, dcol, drow)) {
                (Some(ns), Some(ne)) => *rg = range_from_corners(rg.sheet.clone(), &ns, &ne),
                // Either endpoint off the grid destroys the range.
                _ => *expr = Expr::ErrorLit(ERR_REF.to_string()),
            }
        }
        Expr::Unary(_, inner) => adjust_expr(inner, dcol, drow),
        Expr::Binary(_, l, r) => {
            adjust_expr(l, dcol, drow);
            adjust_expr(r, dcol, drow);
        }
        Expr::Call(_, args) | Expr::UnsupportedCall(_, args) => {
            for a in args {
                adjust_expr(a, dcol, drow);
            }
        }
        // Numbers, strings, booleans and error literals contain no
        // references: a string literal that merely looks like a
        // reference (e.g. "A1") is never adjusted.
        _ => {}
    }
}

/// Adjust a formula for a copy/fill displacement of `(dcol, drow)`
/// — the displacement from the source cell to the target cell
/// (target minus source, in 0-based grid coordinates). This one
/// pure operation expresses both single-cell copy (one target) and
/// range fill (one displacement per target cell).
///
/// Rules: a relative column/row part shifts by the displacement
/// and a `$`-anchored part does not, so `$A1`, `A$1` and `$A$1`
/// each shift only their relative part; both endpoints of a range
/// adjust independently by the same rule; a reference's sheet
/// qualifier is never shifted — `Data!A1` keeps its sheet and its
/// cell parts adjust exactly like an unqualified reference;
/// function names, operators and string literals are untouched.
/// A relative part shifted off the grid (column before `A`, row
/// before `1`) destroys its reference (or its whole range): the
/// adjusted formula carries the `#REF!` error literal there
/// instead, so it still parses and evaluates to `#REF!` — never a
/// corrupt reference like `A0` and never a panic.
///
/// The result is rendered canonically (see [`render_formula`]) and
/// always carries the leading `=`. A formula that does not parse
/// returns the typed [`SheetsError::FormulaParse`].
pub fn adjust_formula(src: &str, dcol: i64, drow: i64) -> Result<String> {
    let mut expr = parse_formula(src)?;
    adjust_expr(&mut expr, dcol, drow);
    Ok(format!("={}", render_formula(&expr)))
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

struct Ctx<'a> {
    wb: &'a Workbook,
    sheet: &'a str,
}

impl<'a> Ctx<'a> {
    fn cell_value(&self, r: &A1Ref) -> Value {
        let name = r.sheet.as_deref().unwrap_or(self.sheet);
        match self.wb.sheet(name) {
            Some(s) => s.value(r.row, r.col),
            None => Value::Error(ERR_REF.to_string()),
        }
    }
    fn range_values(&self, rg: &RangeRef) -> std::result::Result<Vec<Value>, Value> {
        let name = rg.sheet.as_deref().unwrap_or(self.sheet);
        match self.wb.sheet(name) {
            Some(s) => Ok(rg.iter_coords().map(|(r, c)| s.value(r, c)).collect()),
            None => Err(Value::Error(ERR_REF.to_string())),
        }
    }
}

fn err_value(code: &str) -> Value {
    Value::Error(code.to_string())
}

fn type_rank(v: &Value) -> u8 {
    match v {
        Value::Number(_) => 0,
        Value::Text(_) => 1,
        Value::Bool(_) => 2,
        Value::Empty => 0,
        Value::Error(_) => 3,
    }
}

fn compare_values(l: &Value, r: &Value) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    // Empty coerces to the other side's zero (Excel behaviour).
    let zero = |v: &Value| match v {
        Value::Text(_) => Value::Text(String::new()),
        Value::Bool(_) => Value::Bool(false),
        _ => Value::Number(0.0),
    };
    let (l2, r2) = match (l, r) {
        (Value::Empty, other) => (zero(other), other.clone()),
        (other, Value::Empty) => (other.clone(), zero(other)),
        _ => (l.clone(), r.clone()),
    };
    let (rl, rr) = (type_rank(&l2), type_rank(&r2));
    if rl != rr {
        return rl.partial_cmp(&rr);
    }
    match (&l2, &r2) {
        (Value::Number(a), Value::Number(b)) => a.partial_cmp(b),
        (Value::Text(a), Value::Text(b)) => {
            Some(a.to_lowercase().cmp(&b.to_lowercase()))
        }
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        _ => Some(Ordering::Equal),
    }
}

fn eval(ctx: &Ctx, expr: &Expr) -> Result<Value> {
    match expr {
        Expr::Number(n) => Ok(Value::Number(*n)),
        Expr::Str(s) => Ok(Value::Text(s.clone())),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::ErrorLit(code) => Ok(err_value(code)),
        Expr::Cell(r) => Ok(ctx.cell_value(r)),
        Expr::Range(_) => Ok(err_value(ERR_VALUE)), // range in scalar context
        Expr::Unary(UnOp::Neg, e) => {
            let v = eval(ctx, e)?;
            if v.is_error() {
                return Ok(v);
            }
            match v.as_number() {
                Some(n) => Ok(Value::Number(-n)),
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        Expr::Unary(UnOp::Percent, e) => {
            let v = eval(ctx, e)?;
            if v.is_error() {
                return Ok(v);
            }
            match v.as_number() {
                Some(n) => Ok(Value::Number(n / 100.0)),
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        Expr::Binary(op, l, r) => eval_binary(ctx, *op, l, r),
        Expr::Call(name, args) => eval_call(ctx, name, args),
        Expr::UnsupportedCall(name, _) => Err(SheetsError::UnsupportedFunction(name.clone())),
    }
}

fn eval_binary(ctx: &Ctx, op: BinOp, l: &Expr, r: &Expr) -> Result<Value> {
    let lv = eval(ctx, l)?;
    if lv.is_error() {
        return Ok(lv);
    }
    let rv = eval(ctx, r)?;
    if rv.is_error() {
        return Ok(rv);
    }
    match op {
        BinOp::Concat => Ok(Value::Text(format!("{}{}", value_to_string(&lv), value_to_string(&rv)))),
        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            use std::cmp::Ordering::*;
            let ord = compare_values(&lv, &rv);
            let b = match op {
                BinOp::Eq => ord == Some(Equal),
                BinOp::Ne => ord != Some(Equal),
                BinOp::Lt => ord == Some(Less),
                BinOp::Le => matches!(ord, Some(Less) | Some(Equal)),
                BinOp::Gt => ord == Some(Greater),
                BinOp::Ge => matches!(ord, Some(Greater) | Some(Equal)),
                _ => unreachable!(),
            };
            Ok(Value::Bool(b))
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Pow => {
            let (a, b) = match (lv.as_number(), rv.as_number()) {
                (Some(a), Some(b)) => (a, b),
                _ => return Ok(err_value(ERR_VALUE)),
            };
            match op {
                BinOp::Add => Ok(Value::Number(a + b)),
                BinOp::Sub => Ok(Value::Number(a - b)),
                BinOp::Mul => Ok(Value::Number(a * b)),
                BinOp::Div => {
                    if b == 0.0 {
                        Ok(err_value(ERR_DIV0))
                    } else {
                        Ok(Value::Number(a / b))
                    }
                }
                BinOp::Pow => Ok(Value::Number(a.powf(b))),
                _ => unreachable!(),
            }
        }
    }
}

enum AggErr {
    /// A spreadsheet error value to propagate as the result.
    Val(Value),
    /// A typed engine error (unsupported function) to propagate as Err.
    Typed(SheetsError),
}

/// Values fed to an aggregate: ranges expand; a range error is
/// returned as `AggErr::Val` for the propagating aggregates.
fn aggregate_numbers(ctx: &Ctx, args: &[Expr], counta: bool) -> std::result::Result<(Vec<f64>, usize), AggErr> {
    let mut numbers = Vec::new();
    let mut non_empty = 0usize;
    for arg in args {
        match arg {
            Expr::Range(rg) => {
                for v in ctx.range_values(rg).map_err(AggErr::Val)? {
                    match &v {
                        Value::Error(_) => {
                            if counta {
                                non_empty += 1; // COUNTA counts errors, never propagates them
                            } else {
                                return Err(AggErr::Val(v.clone()));
                            }
                        }
                        Value::Number(n) => {
                            numbers.push(*n);
                            non_empty += 1;
                        }
                        Value::Empty => {}
                        _ => non_empty += 1,
                    }
                }
            }
            _ => {
                // Scalar argument errors propagate even for COUNTA.
                let v = eval(ctx, arg).map_err(AggErr::Typed)?;
                match &v {
                    Value::Error(_) => return Err(AggErr::Val(v.clone())),
                    Value::Number(n) => {
                        numbers.push(*n);
                        non_empty += 1;
                    }
                    Value::Empty => {}
                    _ => non_empty += 1,
                }
            }
        }
    }
    Ok((numbers, non_empty))
}

fn eval_call(ctx: &Ctx, name: &str, args: &[Expr]) -> Result<Value> {
    match name {
        "IF" => {
            if args.len() < 2 || args.len() > 3 {
                return Ok(err_value(ERR_VALUE));
            }
            let cond = eval(ctx, &args[0])?;
            if cond.is_error() {
                return Ok(cond);
            }
            match cond.as_bool() {
                Some(true) => eval(ctx, &args[1]),
                Some(false) => {
                    if args.len() == 3 {
                        eval(ctx, &args[2])
                    } else {
                        Ok(Value::Bool(false))
                    }
                }
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        "SUM" | "AVERAGE" | "MIN" | "MAX" | "COUNT" | "COUNTA" => {
            if args.is_empty() {
                return Ok(err_value(ERR_VALUE));
            }
            let counta = name == "COUNTA";
            let (numbers, non_empty) = match aggregate_numbers(ctx, args, counta) {
                Ok(v) => v,
                Err(AggErr::Val(e)) => return Ok(e),
                Err(AggErr::Typed(e)) => return Err(e),
            };
            Ok(match name {
                "SUM" => Value::Number(numbers.iter().sum()),
                "COUNT" => Value::Number(numbers.len() as f64),
                "COUNTA" => Value::Number(non_empty as f64),
                "AVERAGE" => {
                    if numbers.is_empty() {
                        err_value(ERR_DIV0)
                    } else {
                        Value::Number(numbers.iter().sum::<f64>() / numbers.len() as f64)
                    }
                }
                "MIN" => Value::Number(if numbers.is_empty() { 0.0 } else { numbers.iter().copied().fold(f64::INFINITY, f64::min) }),
                "MAX" => Value::Number(if numbers.is_empty() { 0.0 } else { numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max) }),
                _ => unreachable!(),
            })
        }
        "AND" | "OR" => {
            if args.is_empty() {
                return Ok(err_value(ERR_VALUE));
            }
            let mut logicals: Vec<bool> = Vec::new();
            for arg in args {
                match arg {
                    Expr::Range(rg) => {
                        let vals = match ctx.range_values(rg) {
                            Ok(vals) => vals,
                            Err(e) => return Ok(e),
                        };
                        for v in &vals {
                            match &v {
                                Value::Error(_) => return Ok(v.clone()),
                                Value::Bool(b) => logicals.push(*b),
                                Value::Number(n) => logicals.push(*n != 0.0),
                                _ => {} // text/empty in ranges are ignored
                            }
                        }
                    }
                    _ => {
                        let v = eval(ctx, arg)?;
                        if v.is_error() {
                            return Ok(v);
                        }
                        match v.as_bool() {
                            Some(b) => logicals.push(b),
                            None => return Ok(err_value(ERR_VALUE)),
                        }
                    }
                }
            }
            if logicals.is_empty() {
                return Ok(err_value(ERR_VALUE));
            }
            Ok(Value::Bool(if name == "AND" { logicals.iter().all(|b| *b) } else { logicals.iter().any(|b| *b) }))
        }
        "NOT" => {
            if args.len() != 1 {
                return Ok(err_value(ERR_VALUE));
            }
            let v = eval(ctx, &args[0])?;
            if v.is_error() {
                return Ok(v);
            }
            match v.as_bool() {
                Some(b) => Ok(Value::Bool(!b)),
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        "ABS" => {
            if args.len() != 1 {
                return Ok(err_value(ERR_VALUE));
            }
            let v = eval(ctx, &args[0])?;
            if v.is_error() {
                return Ok(v);
            }
            match v.as_number() {
                Some(n) => Ok(Value::Number(n.abs())),
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        "ROUND" => {
            if args.is_empty() || args.len() > 2 {
                return Ok(err_value(ERR_VALUE));
            }
            let v = eval(ctx, &args[0])?;
            if v.is_error() {
                return Ok(v);
            }
            let digits = if args.len() == 2 {
                let d = eval(ctx, &args[1])?;
                if d.is_error() {
                    return Ok(d);
                }
                match d.as_number() {
                    Some(n) => n.trunc() as i32,
                    None => return Ok(err_value(ERR_VALUE)),
                }
            } else {
                0
            };
            match v.as_number() {
                Some(n) => {
                    if !(-300..=300).contains(&digits) {
                        return Ok(err_value(ERR_VALUE));
                    }
                    let f = 10f64.powi(digits);
                    Ok(Value::Number((n * f).round() / f)) // f64::round: half away from zero (Excel)
                }
                None => Ok(err_value(ERR_VALUE)),
            }
        }
        _ => Err(SheetsError::UnsupportedFunction(name.to_string())),
    }
}

/// Evaluate one formula source against a workbook, in the context of
/// `current_sheet`. Spreadsheet errors come back as
/// `Ok(Value::Error(..))`; an unsupported function comes back as the
/// typed `Err(SheetsError::UnsupportedFunction(..))`.
pub fn evaluate_formula(wb: &Workbook, current_sheet: &str, src: &str) -> Result<Value> {
    let expr = parse_formula(src)?;
    let ctx = Ctx { wb, sheet: current_sheet };
    eval(&ctx, &expr)
}

// ---------------------------------------------------------------------------
// CSV (Sheets half of row X-7; .xlsx is a named remainder)
// ---------------------------------------------------------------------------

fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut field = String::new();
    let mut record: Vec<String> = Vec::new();
    let mut in_quotes = false;
    let mut i = 0usize;
    let mut record_started = false;
    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                field.push(c);
                i += 1;
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                    record_started = true;
                    i += 1;
                }
                ',' => {
                    record.push(std::mem::take(&mut field));
                    record_started = true;
                    i += 1;
                }
                '\r' => {
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 1;
                    }
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                    record_started = false;
                    i += 1;
                }
                '\n' => {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                    record_started = false;
                    i += 1;
                }
                _ => {
                    field.push(c);
                    record_started = true;
                    i += 1;
                }
            }
        }
    }
    if record_started || !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

/// Import CSV text as a sheet. Numeric detection: a field that
/// parses in full as an `f64` (Rust syntax: `3`, `-1.5`, `1e5`)
/// becomes a Number cell; an empty field becomes no cell (sparse);
/// anything else becomes a Text cell, untrimmed. Booleans are *not*
/// detected on import (documented).
pub fn import_csv(text: &str, sheet_name: impl Into<String>) -> Result<Sheet> {
    let mut sheet = Sheet::new(sheet_name);
    for (r, record) in parse_csv_records(text).iter().enumerate() {
        for (c, raw) in record.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            let cell = match raw.parse::<f64>() {
                Ok(n) if n.is_finite() => Cell::Number(n),
                _ => Cell::Text(raw.clone()),
            };
            sheet.cells.insert((r as u32, c as u32), cell);
        }
    }
    Ok(sheet)
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Export a sheet to CSV. Formula cells export as their cached
/// values (an uncalculated formula exports as an empty field) —
/// documented; the formula source is never written to CSV. Rows and
/// columns extend to the largest populated coordinate. Records are
/// CRLF-terminated, including the last.
pub fn export_csv(sheet: &Sheet) -> String {
    let max_row = sheet.cells.keys().map(|k| k.0).max();
    let max_col = sheet.cells.keys().map(|k| k.1).max();
    let (max_row, max_col) = match (max_row, max_col) {
        (Some(r), Some(c)) => (r, c),
        _ => return String::new(),
    };
    let mut out = String::new();
    for r in 0..=max_row {
        let mut fields = Vec::new();
        for c in 0..=max_col {
            let f = match sheet.get(r, c) {
                Some(cell) => value_to_string(&cell.effective_value()),
                None => String::new(),
            };
            fields.push(csv_escape(&f));
        }
        out.push_str(&fields.join(","));
        out.push_str("\r\n");
    }
    out
}

impl Sheet {
    pub fn to_csv(&self) -> String {
        export_csv(self)
    }
    pub fn from_csv(text: &str, name: impl Into<String>) -> Result<Sheet> {
        import_csv(text, name)
    }
}

// ---------------------------------------------------------------------------
// XLSX export (Sheets half of row X-7, emit only — Lane L-133)
//
// A `.xlsx` is a ZIP archive of XML parts (SpreadsheetML). The
// package is written by the shared STORED-entry ZIP writer in the
// `il-zip` crate ([`il_zip::zip_stored`], lifted out of the docs
// core in this same lane, on the L-132 lane's recommendation) —
// this exporter builds a different part set over exactly that
// writer, with its fixed 1980 DOS timestamps and this section's
// fixed part order, so the same workbook always exports to
// identical bytes (pinned by test).
//
// Package parts, in entry order: `[Content_Types].xml`,
// `_rels/.rels`, `xl/workbook.xml`, `xl/_rels/workbook.xml.rels`,
// `xl/worksheets/sheet{N}.xml` (one per sheet, in workbook order),
// `xl/sharedStrings.xml`, `xl/styles.xml`. The shared-strings and
// styles parts are ALWAYS present, even when empty, so the part
// list depends only on the sheet count.
//
// Cached values, never a re-parse: a cell is emitted from its
// stored form plus — for a formula — the cached value the engine
// computed for it on the last recalculation ([`Cell::effective_value`],
// the exact value CSV export and every read serve). This exporter
// parses nothing and evaluates nothing.
//
// Cell mapping (every [`Value`] / [`Cell`] kind -> its xlsx form):
//
// | Model | SpreadsheetML |
// |---|---|
// | `Cell::Number(n)`, finite | `<c r="A1"><v>n</v></c>` (integers print without a decimal point, as in [`format_number`]; other finite values use Rust's shortest round-trip decimal, which is plain decimal notation, never an exponent) |
// | `Cell::Number(n)`, non-finite (NaN / ±inf — storable directly in the model, unrepresentable as an xlsx number) | `t="e"` with `<v>#VALUE!</v>` — the engine's own general error code for an unrepresentable value; a fabricated finite number is never written |
// | `Cell::Text(s)` | `t="s"`, `<v>` = the string's index in `xl/sharedStrings.xml` (deduplicated, first-appearance order across the workbook in sheet order, then row/column order) |
// | `Cell::Bool(b)` | `t="b"`, `<v>1</v>` / `<v>0</v>` |
// | `Cell::Error(code)` (and a `Value::Error` generally) | `t="e"`, `<v>` = the engine's code verbatim (`#DIV/0!`, `#CYCLE!`, ...) |
// | `Cell::Empty`, and coordinates with no stored cell | the cell element is OMITTED (sparse rows: a row with no emitted cells is omitted too) — an absent cell and an empty cell are the same thing in this model, and in xlsx |
// | `Cell::Formula(src, cached)` | `<f>` carries the formula text WITHOUT its leading `=` (the parser's own convention: a leading `=` is optional and stripped), XML-escaped; the cached value rides as `<v>` in the form its kind takes above, with these type attributes: text -> `t="str"` (the value is inline in `<v>`, NOT a shared string), bool -> `t="b"`, error -> `t="e"` with `<f>` retained |
// | Formula with NO cached value (`None` cache — never recalculated), or a cache of `Value::Empty` | `<f>` only, NO `<v>` and no `t`: the honest form. A reader recomputes the formula on load; no value — above all not a fabricated `0` — is claimed for a formula this engine has not computed |
// | Formula whose cached value is non-finite | `t="e"` with `<f>` retained and `<v>#VALUE!</v>`, as for a non-finite literal |
//
// A stored format ([`Sheet::formats`]) on an emitted cell becomes
// that cell's `s` style index into `xl/styles.xml`'s `cellXfs`:
// index 0 is the default xf, and each DISTINCT format string used
// by an emitted cell gets one further xf, in first-appearance
// order. The stored strings ARE Excel-style format codes (the
// L-121 vocabulary), so the mapping is: a string that EXACTLY
// matches a built-in format needing no custom `numFmt` entry —
// `General` (id 0), `0` (1), `0.00` (2), `#,##0` (3), `#,##0.00`
// (4), `0%` (9), `0.00%` (10) — maps to that built-in id; EVERY
// other stored string (e.g. `$#,##0.00`, `0.000`, a date pattern)
// becomes a custom `numFmt` with an id >= 164 and the stored
// string carried VERBATIM as its `formatCode` — the exporter does
// not validate format strings against the L-121 rendering grammar,
// it transports them, and Excel applies them by its own rules.
// LOSSY, named: a format stored on a cell that is not emitted (an
// empty / absent cell) has no cell element to carry an `s` index,
// so it does not reach the package at all; and a format on a text,
// boolean or error cell IS carried (its `s` index is emitted) even
// though a number format does not change how those values display.
//
// Sheet names: Excel forbids the characters `[ ] : * ? / \` in
// sheet names, caps names at 31 characters, and requires names to
// be non-empty, unique (case-insensitively) and not begin or end
// with an apostrophe. This core's model allows all of those, so
// the exporter SANITIZES, by this stated rule (the workbook's own
// sheet names are never changed — only their exported form):
// each forbidden character becomes `_`; leading/trailing
// apostrophes are stripped; an empty result becomes `Sheet`; the
// name is truncated to 31 characters; and if the result collides
// with an earlier sheet's exported name (case-insensitively), a
// ` (2)`, ` (3)`, ... suffix is appended, truncating the base
// further so the total stays within 31 characters. Sanitization
// is LOSSY, named here: two sheets whose names differ only in
// forbidden characters export under names that differ only by
// their collision suffix, and a formula's sheet qualifier still
// names the ORIGINAL sheet (formula text is transported verbatim,
// see above) — a reader resolving cross-sheet references in a
// workbook whose sheet names needed sanitizing may not resolve
// them. Workbooks whose sheet names are already Excel-legal —
// the normal case — are entirely unaffected.
//
// XML correctness: every text node and attribute value goes
// through [`xml_escape`] (`&`, `<`, `>`, `"`, `'`; a carriage
// return becomes the character reference `&#13;` so it survives
// XML line-ending normalization; control characters that XML 1.0
// forbids outright — anything below 0x20 except tab/LF/CR — are
// replaced with U+FFFD, the one lossy character mapping, named
// here). A shared-string `<t>` whose text begins or ends with
// whitespace carries `xml:space="preserve"`.
// ---------------------------------------------------------------------------

const XLSX_XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";

const XLSX_CONTENT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const XLSX_PACKAGE_REL_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships";
const XLSX_MAIN_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const XLSX_OFFICE_REL_NS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// XML-escape a text node or attribute value (see the section
/// docs above for the exact rules, including the one lossy
/// mapping: forbidden control characters become U+FFFD).
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// A `<t>`-style element body: the escaped text, with
/// `xml:space="preserve"` exactly when the text begins or ends
/// with whitespace a reader would otherwise trim.
fn xml_text_element(tag: &str, text: &str) -> String {
    let preserve = text.starts_with(|c: char| c.is_whitespace())
        || text.ends_with(|c: char| c.is_whitespace());
    if preserve {
        format!("<{tag} xml:space=\"preserve\">{}</{tag}>", xml_escape(text))
    } else {
        format!("<{tag}>{}</{tag}>", xml_escape(text))
    }
}

/// The `<v>` number text for a finite `f64`: integers print
/// without a decimal point (as in [`format_number`]); other
/// finite values use Rust's shortest round-trip display, which
/// for `f64` is plain decimal notation (never an exponent) and
/// therefore valid SpreadsheetML number text.
fn xlsx_number(n: f64) -> String {
    format_number(n)
}

/// The built-in SpreadsheetML `numFmt` id for a stored format
/// string that EXACTLY matches a built-in format (see the section
/// docs), or `None` when the string needs a custom `numFmt` entry
/// carrying it verbatim.
fn builtin_num_fmt_id(format: &str) -> Option<u32> {
    match format {
        "General" => Some(0),
        "0" => Some(1),
        "0.00" => Some(2),
        "#,##0" => Some(3),
        "#,##0.00" => Some(4),
        "0%" => Some(9),
        "0.00%" => Some(10),
        _ => None,
    }
}

/// Sanitize one sheet name for export (see the section docs for
/// the stated rule) and make it unique against `used` (the
/// lowercased exported names already taken), appending a
/// collision suffix within the 31-character cap.
fn xlsx_sheet_name(name: &str, used: &mut std::collections::HashSet<String>) -> String {
    let mut base: String = name
        .chars()
        .map(|c| if matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\') { '_' } else { c })
        .collect();
    while base.starts_with('\'') {
        base.remove(0);
    }
    while base.ends_with('\'') {
        base.pop();
    }
    if base.trim().is_empty() {
        base = "Sheet".to_string();
    }
    let base: String = base.chars().take(31).collect();
    if used.insert(base.to_lowercase()) {
        return base;
    }
    for n in 2.. {
        let suffix = format!(" ({n})");
        let keep = 31usize.saturating_sub(suffix.chars().count());
        let candidate: String =
            format!("{}{suffix}", base.chars().take(keep).collect::<String>());
        if used.insert(candidate.to_lowercase()) {
            return candidate;
        }
    }
    unreachable!()
}

/// Render the workbook as a `.xlsx` package (SpreadsheetML emit,
/// spec row X-7). See the section docs above for the package
/// parts, the cell/format/sheet-name mapping tables, and every
/// lossy or sanitized mapping.
pub fn to_xlsx(wb: &Workbook) -> Vec<u8> {
    // Exported sheet names (sanitized + deduplicated, in order).
    let mut used_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let sheet_names: Vec<String> =
        wb.sheets.iter().map(|s| xlsx_sheet_name(&s.name, &mut used_names)).collect();

    // One pass over every sheet's cells, in sheet order then
    // (row, col) order: register shared strings and distinct
    // formats in first-appearance order and build each sheet's
    // row XML. Styles are built afterwards from the registries,
    // so a cell's `s` index is final before any part is written.
    let mut shared_strings: Vec<String> = Vec::new();
    let mut shared_index: HashMap<String, usize> = HashMap::new();
    let mut shared_refs: usize = 0;
    let mut formats: Vec<String> = Vec::new();
    let mut sheet_xmls: Vec<String> = Vec::new();
    for sheet in &wb.sheets {
        let mut rows: Vec<(u32, Vec<String>)> = Vec::new();
        for ((row, col), cell) in &sheet.cells {
            if matches!(cell, Cell::Empty) {
                continue;
            }
            let reference = format!("{}{}", col_to_letters(*col), row + 1);
            let style = sheet.format_of(*row, *col).map(|f| {
                let pos = match formats.iter().position(|x| x == f) {
                    Some(i) => i,
                    None => {
                        formats.push(f.to_string());
                        formats.len() - 1
                    }
                };
                pos + 1 // xf 0 is the default; used formats start at 1
            });
            let s_attr = style.map(|s| format!(" s=\"{s}\"")).unwrap_or_default();
            let xml = match cell {
                Cell::Empty => unreachable!(),
                Cell::Number(n) if n.is_finite() => {
                    format!("<c r=\"{reference}\"{s_attr}><v>{}</v></c>", xlsx_number(*n))
                }
                Cell::Number(_) => {
                    format!("<c r=\"{reference}\"{s_attr} t=\"e\"><v>{ERR_VALUE}</v></c>")
                }
                Cell::Text(text) => {
                    shared_refs += 1;
                    let idx = match shared_index.get(text) {
                        Some(i) => *i,
                        None => {
                            let i = shared_strings.len();
                            shared_strings.push(text.clone());
                            shared_index.insert(text.clone(), i);
                            i
                        }
                    };
                    format!("<c r=\"{reference}\"{s_attr} t=\"s\"><v>{idx}</v></c>")
                }
                Cell::Bool(b) => {
                    format!("<c r=\"{reference}\"{s_attr} t=\"b\"><v>{}</v></c>", if *b { 1 } else { 0 })
                }
                Cell::Error(code) => {
                    format!("<c r=\"{reference}\"{s_attr} t=\"e\"><v>{}</v></c>", xml_escape(code))
                }
                Cell::Formula(src, cached) => {
                    let body = src.strip_prefix('=').unwrap_or(src);
                    let f = format!("<f>{}</f>", xml_escape(body));
                    match cached {
                        Some(Value::Number(n)) if n.is_finite() => format!(
                            "<c r=\"{reference}\"{s_attr}>{f}<v>{}</v></c>",
                            xlsx_number(*n)
                        ),
                        Some(Value::Number(_)) => format!(
                            "<c r=\"{reference}\"{s_attr} t=\"e\">{f}<v>{ERR_VALUE}</v></c>"
                        ),
                        Some(Value::Text(text)) => format!(
                            "<c r=\"{reference}\"{s_attr} t=\"str\">{f}{}</c>",
                            xml_text_element("v", text)
                        ),
                        Some(Value::Bool(b)) => format!(
                            "<c r=\"{reference}\"{s_attr} t=\"b\">{f}<v>{}</v></c>",
                            if *b { 1 } else { 0 }
                        ),
                        Some(Value::Error(code)) => format!(
                            "<c r=\"{reference}\"{s_attr} t=\"e\">{f}<v>{}</v></c>",
                            xml_escape(code)
                        ),
                        // No computed value: <f> only, no <v> —
                        // the honest form (see the mapping table).
                        Some(Value::Empty) | None => {
                            format!("<c r=\"{reference}\"{s_attr}>{f}</c>")
                        }
                    }
                }
            };
            match rows.last_mut() {
                Some((r, cells)) if *r == *row => cells.push(xml),
                _ => rows.push((*row, vec![xml])),
            }
        }
        let mut xml = format!(
            "{XLSX_XML_DECL}<worksheet xmlns=\"{XLSX_MAIN_NS}\"><sheetData>"
        );
        for (row, cells) in &rows {
            xml.push_str(&format!("<row r=\"{}\">", row + 1));
            for c in cells {
                xml.push_str(c);
            }
            xml.push_str("</row>");
        }
        xml.push_str("</sheetData></worksheet>");
        sheet_xmls.push(xml);
    }

    // styles.xml: custom numFmts (ids from 164, in registry order)
    // for every distinct format that is not an exact built-in,
    // then one cellXf per distinct format, after the default xf.
    let mut custom_ids: HashMap<String, u32> = HashMap::new();
    let mut num_fmts = String::new();
    for f in &formats {
        if builtin_num_fmt_id(f).is_none() {
            let id = 164 + custom_ids.len() as u32;
            custom_ids.insert(f.clone(), id);
            num_fmts.push_str(&format!(
                "<numFmt numFmtId=\"{id}\" formatCode=\"{}\"/>",
                xml_escape(f)
            ));
        }
    }
    let mut styles = format!("{XLSX_XML_DECL}<styleSheet xmlns=\"{XLSX_MAIN_NS}\">");
    if !custom_ids.is_empty() {
        styles.push_str(&format!("<numFmts count=\"{}\">{num_fmts}</numFmts>", custom_ids.len()));
    }
    styles.push_str("<fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>");
    styles.push_str("<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills>");
    styles.push_str("<borders count=\"1\"><border/></borders>");
    styles.push_str("<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>");
    styles.push_str(&format!("<cellXfs count=\"{}\">", formats.len() + 1));
    styles.push_str("<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>");
    for f in &formats {
        let id = builtin_num_fmt_id(f).unwrap_or_else(|| custom_ids[f]);
        let apply = if id == 0 { 0 } else { 1 };
        styles.push_str(&format!(
            "<xf numFmtId=\"{id}\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"{apply}\"/>"
        ));
    }
    styles.push_str("</cellXfs></styleSheet>");

    // sharedStrings.xml (always present, even when empty).
    let mut sst = format!(
        "{XLSX_XML_DECL}<sst xmlns=\"{XLSX_MAIN_NS}\" count=\"{shared_refs}\" uniqueCount=\"{}\">",
        shared_strings.len()
    );
    for s in &shared_strings {
        sst.push_str("<si>");
        sst.push_str(&xml_text_element("t", s));
        sst.push_str("</si>");
    }
    sst.push_str("</sst>");

    // workbook.xml + its relationships.
    let mut workbook_xml = format!(
        "{XLSX_XML_DECL}<workbook xmlns=\"{XLSX_MAIN_NS}\" xmlns:r=\"{XLSX_OFFICE_REL_NS}\"><sheets>"
    );
    for (i, name) in sheet_names.iter().enumerate() {
        workbook_xml.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
            xml_escape(name),
            i + 1,
            i + 1
        ));
    }
    workbook_xml.push_str("</sheets></workbook>");
    let mut workbook_rels = format!(
        "{XLSX_XML_DECL}<Relationships xmlns=\"{XLSX_PACKAGE_REL_NS}\">"
    );
    for i in 0..wb.sheets.len() {
        workbook_rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Type=\"{XLSX_OFFICE_REL_NS}/worksheet\" Target=\"worksheets/sheet{}.xml\"/>",
            i + 1,
            i + 1
        ));
    }
    workbook_rels.push_str(&format!(
        "<Relationship Id=\"rId{}\" Type=\"{XLSX_OFFICE_REL_NS}/sharedStrings\" Target=\"sharedStrings.xml\"/>",
        wb.sheets.len() + 1
    ));
    workbook_rels.push_str(&format!(
        "<Relationship Id=\"rId{}\" Type=\"{XLSX_OFFICE_REL_NS}/styles\" Target=\"styles.xml\"/>",
        wb.sheets.len() + 2
    ));
    workbook_rels.push_str("</Relationships>");

    // [Content_Types].xml + the package root relationships.
    let mut content_types = format!(
        "{XLSX_XML_DECL}<Types xmlns=\"{XLSX_CONTENT_NS}\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
    );
    for i in 0..wb.sheets.len() {
        content_types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
            i + 1
        ));
    }
    content_types.push_str("<Override PartName=\"/xl/sharedStrings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/></Types>");
    let root_rels = format!(
        "{XLSX_XML_DECL}<Relationships xmlns=\"{XLSX_PACKAGE_REL_NS}\"><Relationship Id=\"rId1\" Type=\"{XLSX_OFFICE_REL_NS}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
    );

    // Assemble in the fixed part order documented above.
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
    ];
    let sheet_names_owned: Vec<String> =
        (0..wb.sheets.len()).map(|i| format!("xl/worksheets/sheet{}.xml", i + 1)).collect();
    for (name, xml) in sheet_names_owned.iter().zip(sheet_xmls.iter()) {
        entries.push((name.as_str(), xml.as_bytes()));
    }
    entries.push(("xl/sharedStrings.xml", sst.as_bytes()));
    entries.push(("xl/styles.xml", styles.as_bytes()));
    il_zip::zip_stored(&entries)
}

impl Workbook {
    /// This workbook as a `.xlsx` package — [`to_xlsx`], as a
    /// method beside [`Sheet::to_csv`].
    pub fn to_xlsx(&self) -> Vec<u8> {
        to_xlsx(self)
    }
}

// ---------------------------------------------------------------------------
// XLSX import (Sheets half of row X-7, slice 2 — Lane L-153) — the
// inverse of the emitter above, following the tree's import-honesty
// pattern (the calendar core's ICS importer, Lane L-123; the docs
// core's DOCX importer, Lane L-152): whole-file failures import
// NOTHING and are typed [`XlsxImportError`]s; constructs that would
// change meaning on a guess REFUSE typed; losses that are external
// to the model import with named [`XlsxImportWarning`]s carried on
// the [`XlsxImport`] result. Nothing is silently dropped.
//
// The package is read through `il-zip`'s general reader
// ([`il_zip::zip_read`]). STORED and DEFLATE entries import:
// DEFLATE — which is the DEFAULT output of Microsoft Excel — is
// decoded by `il-zip`'s hand-rolled RFC 1951 inflater (Lane
// L-155), with the CRC verified against the decompressed bytes.
// A package whose entries use any OTHER compression method is
// refused with
// `XlsxImportError::Zip(ZipError::UnsupportedCompression)` naming
// the entry, and a corrupt DEFLATE stream is refused with
// `XlsxImportError::Zip(ZipError::Inflate)` naming the entry and
// the inflate failure. This tree's own [`to_xlsx`] output (always
// STORED) and foreign packages written either way (e.g. Python
// `zipfile` with `ZIP_STORED` or `ZIP_DEFLATED`) all import.
//
// Inverse mapping (emitter construct -> what comes back):
//
// | SpreadsheetML | Import result |
// |---|---|
// | `xl/workbook.xml` `<sheet>` order + names, `r:id` resolved through `xl/_rels/workbook.xml.rels` | the workbook's sheets, in file order, under their file names (the emitter's sheet-name sanitization is NOT reversed — it was lossy at emit and the original names are not in the package) |
// | `t="s"` cell, `<v>` an index into `xl/sharedStrings.xml` | `Cell::Text` with that string. A shared string `<si>`'s text is the concatenation of its `<t>` descendants (rich-text runs join with no separator), EXCLUDING phonetic-guide `<rPh>` subtrees, whose `<t>` is a pronunciation guide, not cell text |
// | numeric cell (no `t`, or `t="n"`) | `Cell::Number` from `<v>` |
// | `t="b"` | `Cell::Bool` (`1`/`true` is true, `0`/`false` is false) |
// | `t="e"` | `Cell::Error` with the code verbatim |
// | `t="str"` (a formula's cached string) | the cached `Value::Text` |
// | `t="inlineStr"` with `<is>` | `Cell::Text`, concatenated by the shared-string rule above. The emitter never writes inline strings (its text is always shared), so this exists for foreign files |
// | `<f>` | `Cell::Formula` whose source is `"=" + <f> text` (the model's convention: sources carry the leading `=` the package omits), with the cached value taken from the cell's `t`/`<v>`/`<is>` exactly as written — no `<v>` means a `None` cache. The importer NEVER evaluates: a cached value that disagrees with the model's own evaluation is NOT an import error, because reads serve caches throughout this core and the model's recalculation (the next edit, or [`Workbook::recalc_all`]) recomputes it |
// | a cell's `s` index into `xl/styles.xml` `cellXfs` | the stored format string, by the inverse of the emitter's registry: a custom `numFmt` (ids from 164) carries its `formatCode` verbatim; the built-in ids the emitter uses map back to their strings (`0` -> `General`, `1` -> `0`, `2` -> `0.00`, `3` -> `#,##0`, `4` -> `#,##0.00`, `9` -> `0%`, `10` -> `0.00%`). Any other style — an `s` index past the end of `cellXfs`, or an `xf` whose `numFmtId` is neither a custom entry nor one of those built-ins — is NEVER guessed: the cell imports unformatted with a warning (below) |
// | a styled cell with no value (`<c r="B2" s="1"/>`) | no cell (the model has nothing to hold), but its mapped format IS stored in [`Sheet::formats`] — the one direction this mapping is not symmetric, because the emitter drops a format on an empty cell while the model can hold it |
// | rows/cells by `r` attribute | coordinates from `r`; a cell without `r` takes the next column after the previous cell in its row, and a row without `r` takes the next row after the previous row (the spreadsheet convention) |
// | `<mergeCells>` where every non-anchor cell in each range is empty | the values at the anchor cells import normally (the model has no merge concept, and nothing it could hold is lost) + a `MergedCells` warning per range |
// | `<mergeCells>` where a non-anchor cell holds a value | REFUSED: [`XlsxImportError::UnsupportedConstruct`] — importing would silently drop that value |
// | shared / array / data-table formulas (`<f t="shared"|"array"|"dataTable">`) | REFUSED: [`XlsxImportError::UnsupportedConstruct`] — their text is defined relative to a master formula or an array range the model does not carry; storing it verbatim would change its meaning |
// | a cell `t` this importer does not know | REFUSED: [`XlsxImportError::UnsupportedCellType`] naming the type |
// | charts, drawings, images, pivot tables/caches, external-link parts, document properties, and any other package part the importer does not consume | the part is not applied + an `IgnoredPart` warning naming it (they hold no cell values) |
// | `<definedNames>` in `workbook.xml`, `<externalReferences>` | warnings (`DefinedName` per name, one `ExternalLinks`): the model has no named-range or external-workbook home; formula text that references them is transported verbatim, as the emitter transports it |
// | worksheet elements carrying rules/presentation but no values (`dataValidations`, `conditionalFormatting`, `hyperlinks`, `tableParts`, `autoFilter`, sheet protection, drawings, ...) | dropped + an `IgnoredWorksheetElement` warning per element kind per sheet. Pure view/structure elements (`sheetViews`, `dimension`, `cols`, page setup/margins, ...) are skipped silently — they carry nothing a user authored |
// | a worksheet part listed in `workbook.xml` but missing from the package (or its `r:id` unresolvable) | REFUSED: [`XlsxImportError::MissingWorksheetPart`] — a listed sheet's data cannot be invented |
//
// The imported [`Workbook`] carries NO identity: a `.xlsx` package
// in this emitter's shape carries no workbook id, owner or title,
// and the importer invents none. The caller (the sheets service)
// assigns identity, exactly as the DOCX importer leaves document
// identity to its caller.
// ---------------------------------------------------------------------------

/// The outcome of a successful [`from_xlsx`]: the imported workbook
/// plus every named, non-fatal loss the file carried that the model
/// does not (mirrors the DOCX/ICS importers' result shape).
#[derive(Debug, Clone, PartialEq)]
pub struct XlsxImport {
    pub workbook: Workbook,
    pub warnings: Vec<XlsxImportWarning>,
}

/// A named, non-fatal loss recorded during `.xlsx` import: the
/// workbook WAS imported, and this is exactly what the file carried
/// that the model does not. A warning never changes imported cell
/// values — it names data the model has no field for. Warnings are
/// deduplicated: the same loss is named once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XlsxImportWarning {
    /// A cell's `s` index does not resolve into `xl/styles.xml`'s
    /// `cellXfs` (out of range, or no styles part at all): the cell
    /// imported with no format.
    UnknownStyleIndex { sheet: String, index: u32 },
    /// A `cellXfs` entry a cell uses carries a `numFmtId` that is
    /// neither a custom `numFmt` in the file nor one of the
    /// built-in ids the emitter uses: the cell imported with no
    /// format — the id is never guessed into a format string.
    UnmappedNumFmtId { xf_index: u32, num_fmt_id: u32 },
    /// A merged range whose non-anchor cells were all empty: the
    /// anchor cell's value imported; the merge itself has no model
    /// concept and is not carried.
    MergedCells { sheet: String, range: String },
    /// A defined name (named range / formula) in `workbook.xml`:
    /// the model has no home for it. Formulas referencing it are
    /// transported verbatim.
    DefinedName { name: String },
    /// The workbook references external workbooks
    /// (`<externalReferences>`): the model has no external-link
    /// home; formulas referencing them are transported verbatim.
    ExternalLinks,
    /// A worksheet element carrying rules or presentation but no
    /// cell values (data validations, conditional formatting,
    /// hyperlinks, table parts, ...). Dropped, and named here.
    IgnoredWorksheetElement { sheet: String, element: String },
    /// A package part the importer does not consume (charts,
    /// drawings, media, pivot caches, document properties, ...).
    /// Its content is not applied; it holds no cell values.
    IgnoredPart { part: String },
}

impl XlsxImportWarning {
    /// Stable machine-readable code for this warning (the sheets
    /// service surfaces it in its import response JSON).
    pub fn code(&self) -> &'static str {
        match self {
            XlsxImportWarning::UnknownStyleIndex { .. } => "unknown_style_index",
            XlsxImportWarning::UnmappedNumFmtId { .. } => "unmapped_num_fmt_id",
            XlsxImportWarning::MergedCells { .. } => "merged_cells",
            XlsxImportWarning::DefinedName { .. } => "defined_name",
            XlsxImportWarning::ExternalLinks => "external_links",
            XlsxImportWarning::IgnoredWorksheetElement { .. } => {
                "ignored_worksheet_element"
            }
            XlsxImportWarning::IgnoredPart { .. } => "ignored_part",
        }
    }
}

impl std::fmt::Display for XlsxImportWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XlsxImportWarning::UnknownStyleIndex { sheet, index } => write!(
                f,
                "cell style index {index} in sheet {sheet} does not resolve in xl/styles.xml: cell imported unformatted"
            ),
            XlsxImportWarning::UnmappedNumFmtId { xf_index, num_fmt_id } => write!(
                f,
                "style xf {xf_index} uses numFmtId {num_fmt_id}, which is neither a custom numFmt nor a built-in this importer maps: cells using it imported unformatted"
            ),
            XlsxImportWarning::MergedCells { sheet, range } => write!(
                f,
                "merged range {range} in sheet {sheet}: the model has no merge concept; the anchor cell's value was imported and the merge is not carried"
            ),
            XlsxImportWarning::DefinedName { name } => write!(
                f,
                "defined name {name} dropped: the model has no named-range home"
            ),
            XlsxImportWarning::ExternalLinks => write!(
                f,
                "workbook references external workbooks: the model has no external-link home; formulas referencing them were transported verbatim"
            ),
            XlsxImportWarning::IgnoredWorksheetElement { sheet, element } => write!(
                f,
                "worksheet element {element} in sheet {sheet} dropped: it carries rules or presentation the model does not hold"
            ),
            XlsxImportWarning::IgnoredPart { part } => {
                write!(f, "package part {part} not consumed by the importer: its content is not applied")
            }
        }
    }
}

/// Why a `.xlsx` package could not be imported at all. A failure
/// imports NOTHING: the package is too unreliable — or carries a
/// construct whose meaning cannot be guessed — to trust any of it.
#[derive(Debug, Error)]
pub enum XlsxImportError {
    /// The ZIP layer refused the archive (not a ZIP, truncated,
    /// corrupt, CRC mismatch, a corrupt DEFLATE stream, or an
    /// entry compressed with a method other than STORED/DEFLATE;
    /// see [`il_zip::ZipError`]).
    #[error("xlsx package could not be read: {0}")]
    Zip(#[from] il_zip::ZipError),
    /// The package has no `xl/workbook.xml` part.
    #[error("xlsx package has no xl/workbook.xml part")]
    MissingWorkbookXml,
    /// A sheet listed in `xl/workbook.xml` resolves to a worksheet
    /// part that is not in the package (or its `r:id` does not
    /// resolve at all; then `target` names the relationship id).
    #[error("worksheet part for sheet {sheet} is missing from the package (target {target})")]
    MissingWorksheetPart { sheet: String, target: String },
    /// A consumed package part is not valid UTF-8.
    #[error("package part {part} is not valid UTF-8")]
    InvalidUtf8 { part: String },
    /// A consumed package part is not well-formed XML; `position`
    /// is the byte offset within the part where parsing failed.
    #[error("malformed XML in {part} at byte {position}: {message}")]
    MalformedXml { part: String, position: usize, message: String },
    /// Well-formed XML whose workbook structure the model cannot
    /// hold (bad references, unparseable values, a shared-string
    /// index out of range, duplicate cells, ...).
    #[error("malformed workbook structure: {0}")]
    MalformedWorkbook(String),
    /// A construct outside the model that would CHANGE MEANING if
    /// guessed or dropped (shared/array/data-table formulas, a
    /// merged range holding a value outside its anchor cell).
    #[error("construct {construct} is not representable in the workbook model; refusing to guess its meaning")]
    UnsupportedConstruct { construct: String },
    /// A cell carries a `t` type this importer does not know; its
    /// value cannot be mapped without guessing.
    #[error("cell {reference} in sheet {sheet} has unsupported cell type t=\"{cell_type}\"")]
    UnsupportedCellType { sheet: String, reference: String, cell_type: String },
}

fn xlsx_push_warning(warnings: &mut Vec<XlsxImportWarning>, warning: XlsxImportWarning) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

/// The stored format string for one of the built-in SpreadsheetML
/// `numFmt` ids the emitter uses — the exact inverse of
/// [`builtin_num_fmt_id`] — or `None` for any other id (another
/// built-in, or a custom id with no `numFmt` entry): the importer
/// never guesses a format string for an id the emitter's registry
/// does not define.
fn builtin_num_fmt_string(id: u32) -> Option<&'static str> {
    match id {
        0 => Some("General"),
        1 => Some("0"),
        2 => Some("0.00"),
        3 => Some("#,##0"),
        4 => Some("#,##0.00"),
        9 => Some("0%"),
        10 => Some("0.00%"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Hand-rolled XML pull parser (XLSX import only)
//
// NOTE (parser duplication, deliberate): `il-docs-core` has a
// hand-rolled XML pull parser of this same design (Lane L-152),
// private to that crate. This is a second, independent
// implementation of the same small pattern, written inside
// il-sheets-core rather than shared, for crate-boundary discipline:
// neither core may depend on the other, and extracting a shared
// parser crate is a workspace-structure decision above this lane's
// scope (the lane brief reserves it to the coordinator). The two
// parsers therefore exist side by side, each owned by the importer
// it serves; if a third consumer appears, an `il-xml` extraction is
// the natural follow-on.
//
// Tokenizes into a small DOM: elements (qualified name, attributes,
// children) and text nodes. Supports exactly what OOXML parts use:
// start/end/empty elements, attributes with single or double
// quotes, text, CDATA sections, comments, processing instructions,
// DOCTYPE, the five predefined entities and numeric character
// references. Anything malformed — mismatched end tags, unclosed
// elements, bad entities, stray text outside the root — is a typed
// [`XlsxImportError::MalformedXml`] carrying the byte position.
// Element/attribute matching in the consumer is by LOCAL name (the
// part after the last `:`), so any prefix bound to the
// SpreadsheetML namespace parses; the emitter's unprefixed shape
// (default namespace) is the common case.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum XlsxXmlNode {
    Element(XlsxXmlElement),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XlsxXmlElement {
    /// Qualified name as written (e.g. `x:worksheet`).
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XlsxXmlNode>,
}

fn xlsx_xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

impl XlsxXmlElement {
    fn local(&self) -> &str {
        xlsx_xml_local_name(&self.name)
    }
    /// Attribute value by exact qualified name; for a qualified
    /// query (`r:id`), fall back to a local-name match so any
    /// prefix bound to the relationships namespace resolves.
    fn attr(&self, name: &str) -> Option<&str> {
        if let Some(v) = self.attrs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str()) {
            return Some(v);
        }
        if name.contains(':') {
            return self
                .attrs
                .iter()
                .find(|(n, _)| xlsx_xml_local_name(n) == xlsx_xml_local_name(name))
                .map(|(_, v)| v.as_str());
        }
        None
    }
    fn child_elements(&self) -> impl Iterator<Item = &XlsxXmlElement> {
        self.children.iter().filter_map(|n| match n {
            XlsxXmlNode::Element(e) => Some(e),
            XlsxXmlNode::Text(_) => None,
        })
    }
    fn child(&self, local: &str) -> Option<&XlsxXmlElement> {
        self.child_elements().find(|e| e.local() == local)
    }
    /// Concatenated direct text-node children (used for `<v>`/`<f>`).
    fn text_content(&self) -> String {
        let mut out = String::new();
        for n in &self.children {
            if let XlsxXmlNode::Text(t) = n {
                out.push_str(t);
            }
        }
        out
    }
    /// The text of an `<si>` / `<is>` string: every descendant
    /// `<t>`'s text concatenated in document order (rich-text runs
    /// join with no separator), EXCLUDING `<rPh>` phonetic-guide
    /// subtrees — their `<t>` is a pronunciation guide, not text.
    fn string_text(&self) -> String {
        fn walk(el: &XlsxXmlElement, out: &mut String, phonetic: bool) {
            for n in &el.children {
                match n {
                    XlsxXmlNode::Text(t) => {
                        if el.local() == "t" && !phonetic {
                            out.push_str(t);
                        }
                    }
                    XlsxXmlNode::Element(child) => {
                        walk(child, out, phonetic || child.local() == "rPh")
                    }
                }
            }
        }
        let mut out = String::new();
        walk(self, &mut out, false);
        out
    }
}

struct XlsxXmlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    part: String,
}

impl<'a> XlsxXmlParser<'a> {
    fn new(src: &'a str, part: &str) -> XlsxXmlParser<'a> {
        XlsxXmlParser { src, bytes: src.as_bytes(), pos: 0, part: part.to_string() }
    }

    fn err(&self, position: usize, message: impl Into<String>) -> XlsxImportError {
        XlsxImportError::MalformedXml {
            part: self.part.clone(),
            position,
            message: message.into(),
        }
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn parse_document(&mut self) -> std::result::Result<XlsxXmlElement, XlsxImportError> {
        self.skip_misc()?;
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'<' || self.starts_with("</") {
            return Err(self.err(self.pos, "no root element"));
        }
        let root = self.parse_element()?;
        self.skip_misc()?;
        if self.pos != self.bytes.len() {
            return Err(self.err(self.pos, "content after the root element"));
        }
        Ok(root)
    }

    /// Whitespace, `<?...?>`, `<!--...-->`, and `<!DOCTYPE...>`
    /// outside the root element.
    fn skip_misc(&mut self) -> std::result::Result<(), XlsxImportError> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
            } else if self.starts_with("<!--") {
                self.skip_comment()?;
            } else if self.starts_with("<!") {
                self.skip_declaration()?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_pi(&mut self) -> std::result::Result<(), XlsxImportError> {
        let start = self.pos;
        match self.src[self.pos..].find("?>") {
            Some(off) => {
                self.pos += off + 2;
                Ok(())
            }
            None => Err(self.err(start, "unterminated processing instruction")),
        }
    }

    fn skip_comment(&mut self) -> std::result::Result<(), XlsxImportError> {
        let start = self.pos;
        match self.src[self.pos..].find("-->") {
            Some(off) => {
                self.pos += off + 3;
                Ok(())
            }
            None => Err(self.err(start, "unterminated comment")),
        }
    }

    fn skip_declaration(&mut self) -> std::result::Result<(), XlsxImportError> {
        // `<!DOCTYPE ...>` possibly carrying an internal subset in
        // brackets; scan to the closing `>` at bracket depth 0.
        let start = self.pos;
        let mut depth = 0i32;
        let mut i = self.pos;
        while i < self.bytes.len() {
            match self.bytes[i] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                b'>' if depth <= 0 => {
                    self.pos = i + 1;
                    return Ok(());
                }
                _ => {}
            }
            i += 1;
        }
        Err(self.err(start, "unterminated declaration"))
    }

    fn parse_name(&mut self) -> std::result::Result<String, XlsxImportError> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.') || b >= 0x80 {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err(start, "expected an element or attribute name"));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn decode_entities(&self, raw: &str, base: usize) -> std::result::Result<String, XlsxImportError> {
        if !raw.contains('&') {
            return Ok(raw.to_string());
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        let mut offset = 0usize;
        while let Some(amp) = rest.find('&') {
            out.push_str(&rest[..amp]);
            let Some(semi) = rest[amp..].find(';') else {
                return Err(self.err(base + offset + amp, "unterminated entity reference"));
            };
            let entity = &rest[amp + 1..amp + semi];
            let decoded = match entity {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let code = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                        u32::from_str_radix(hex, 16)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>()
                    } else {
                        return Err(self.err(
                            base + offset + amp,
                            format!("unknown entity reference &{entity};"),
                        ));
                    };
                    match code.ok().and_then(char::from_u32) {
                        Some(c) => c,
                        None => {
                            return Err(self.err(
                                base + offset + amp,
                                format!("invalid numeric character reference &{entity};"),
                            ))
                        }
                    }
                }
            };
            out.push(decoded);
            offset += amp + semi + 1;
            rest = &rest[amp + semi + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn parse_element(&mut self) -> std::result::Result<XlsxXmlElement, XlsxImportError> {
        // Caller guarantees bytes[pos] == '<' and not an end tag.
        let elem_start = self.pos;
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs: Vec<(String, String)> = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(self.err(elem_start, format!("unterminated element <{name}>")));
            }
            if self.starts_with("/>") {
                self.pos += 2;
                return Ok(XlsxXmlElement { name, attrs, children: Vec::new() });
            }
            if self.bytes[self.pos] == b'>' {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'=' {
                return Err(self.err(self.pos, format!("attribute {attr_name} has no value")));
            }
            self.pos += 1;
            self.skip_ws();
            if self.pos >= self.bytes.len() || !matches!(self.bytes[self.pos], b'"' | b'\'') {
                return Err(self.err(self.pos, format!("attribute {attr_name} value is not quoted")));
            }
            let quote = self.bytes[self.pos];
            self.pos += 1;
            let value_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != quote {
                if self.bytes[self.pos] == b'<' {
                    return Err(self.err(self.pos, "'<' in an attribute value"));
                }
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return Err(self.err(value_start, "unterminated attribute value"));
            }
            let raw = &self.src[value_start..self.pos];
            let value = self.decode_entities(raw, value_start)?;
            self.pos += 1; // closing quote
            if !attrs.iter().any(|(n, _)| n == &attr_name) {
                attrs.push((attr_name, value));
            }
        }
        // Content until the matching end tag.
        let mut children: Vec<XlsxXmlNode> = Vec::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(self.err(elem_start, format!("element <{name}> is never closed")));
            }
            if self.starts_with("</") {
                let end_start = self.pos;
                self.pos += 2;
                let end_name = self.parse_name()?;
                self.skip_ws();
                if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'>' {
                    return Err(self.err(end_start, "malformed end tag"));
                }
                self.pos += 1;
                if end_name != name {
                    return Err(self.err(
                        end_start,
                        format!("end tag </{end_name}> does not match <{name}>"),
                    ));
                }
                return Ok(XlsxXmlElement { name, attrs, children });
            }
            if self.starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                let cdata_start = self.pos;
                self.pos += "<![CDATA[".len();
                match self.src[self.pos..].find("]]>") {
                    Some(off) => {
                        children.push(XlsxXmlNode::Text(self.src[self.pos..self.pos + off].to_string()));
                        self.pos += off + 3;
                    }
                    None => return Err(self.err(cdata_start, "unterminated CDATA section")),
                }
                continue;
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
                continue;
            }
            if self.bytes[self.pos] == b'<' {
                children.push(XlsxXmlNode::Element(self.parse_element()?));
                continue;
            }
            // Text run up to the next markup.
            let text_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'<' {
                self.pos += 1;
            }
            let text = self.decode_entities(&self.src[text_start..self.pos], text_start)?;
            if !text.is_empty() {
                children.push(XlsxXmlNode::Text(text));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// XLSX import: package walk
// ---------------------------------------------------------------------------

/// One workbook relationship: its type URI and raw target.
struct XlsxRel {
    rel_type: String,
    target: String,
}

/// The parsed `xl/styles.xml`: custom `numFmt` format codes by id,
/// and the `numFmtId` of each `cellXfs` entry, in order.
struct XlsxStyles {
    custom: HashMap<u32, String>,
    xfs: Vec<u32>,
}

/// Worksheet elements that carry rules or presentation but no cell
/// values: dropped with an [`XlsxImportWarning::IgnoredWorksheetElement`].
const XLSX_WARN_SHEET_ELEMENTS: &[&str] = &[
    "dataValidations",
    "conditionalFormatting",
    "hyperlinks",
    "tableParts",
    "autoFilter",
    "sheetProtection",
    "protectedRanges",
    "dataConsolidate",
    "oleObjects",
    "controls",
    "drawing",
    "legacyDrawing",
    "ignoredErrors",
];

/// Worksheet elements that are pure view/structure state (window
/// views, dimensions, column widths, page setup): skipped silently.
const XLSX_SILENT_SHEET_ELEMENTS: &[&str] = &[
    "sheetPr",
    "sheetViews",
    "sheetFormatPr",
    "dimension",
    "cols",
    "pageMargins",
    "pageSetup",
    "printOptions",
    "headerFooter",
    "rowBreaks",
    "colBreaks",
    "sheetCalcPr",
    "phoneticPr",
];

fn xlsx_part_text(bytes: &[u8], part: &str) -> std::result::Result<String, XlsxImportError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| XlsxImportError::InvalidUtf8 { part: part.to_string() })
}

fn xlsx_parse_part(
    bytes: &[u8],
    part: &str,
) -> std::result::Result<XlsxXmlElement, XlsxImportError> {
    let text = xlsx_part_text(bytes, part)?;
    XlsxXmlParser::new(&text, part).parse_document()
}

fn xlsx_malformed(message: impl Into<String>) -> XlsxImportError {
    XlsxImportError::MalformedWorkbook(message.into())
}

/// Resolve a workbook relationship target to a package part name:
/// targets are relative to `xl/` unless package-absolute (`/xl/...`).
fn xlsx_part_name(target: &str) -> String {
    if let Some(stripped) = target.strip_prefix('/') {
        stripped.to_string()
    } else if target.starts_with("xl/") {
        target.to_string()
    } else {
        format!("xl/{target}")
    }
}

/// Map a cell's `s` index to its stored format string, by the
/// inverse registry (see the section docs). An unresolvable style
/// is a named warning and NO format — never a guess.
fn xlsx_resolve_format(
    styles: Option<&XlsxStyles>,
    index: u32,
    sheet: &str,
    warnings: &mut Vec<XlsxImportWarning>,
) -> Option<String> {
    let Some(styles) = styles else {
        xlsx_push_warning(
            warnings,
            XlsxImportWarning::UnknownStyleIndex { sheet: sheet.to_string(), index },
        );
        return None;
    };
    let Some(&num_fmt_id) = styles.xfs.get(index as usize) else {
        xlsx_push_warning(
            warnings,
            XlsxImportWarning::UnknownStyleIndex { sheet: sheet.to_string(), index },
        );
        return None;
    };
    if let Some(format) = styles.custom.get(&num_fmt_id) {
        return Some(format.clone());
    }
    if let Some(format) = builtin_num_fmt_string(num_fmt_id) {
        return Some(format.to_string());
    }
    xlsx_push_warning(
        warnings,
        XlsxImportWarning::UnmappedNumFmtId { xf_index: index, num_fmt_id },
    );
    None
}

/// A cell's value as its `t` attribute and `<v>` / `<is>` children
/// state it — used for literal cells and for a formula's cache
/// alike. `Ok(None)` is "the file states no value" (no `<v>` and no
/// `<is>`): for a literal that is a styled empty cell; for a
/// formula it is the never-computed form.
#[allow(clippy::too_many_arguments)]
fn xlsx_cell_value(
    cell_type: &str,
    v: Option<&XlsxXmlElement>,
    is: Option<&XlsxXmlElement>,
    shared_strings: &[String],
    shared_present: bool,
    sheet: &str,
    reference: &str,
) -> std::result::Result<Option<Value>, XlsxImportError> {
    match cell_type {
        "n" => match v {
            None => Ok(None),
            Some(v) => {
                let text = v.text_content();
                let n: f64 = text.trim().parse().map_err(|_| {
                    xlsx_malformed(format!(
                        "cell {reference} in sheet {sheet} has unparseable number value {text:?}"
                    ))
                })?;
                Ok(Some(Value::Number(n)))
            }
        },
        "s" => match v {
            None => Ok(None),
            Some(v) => {
                if !shared_present {
                    return Err(xlsx_malformed(format!(
                        "cell {reference} in sheet {sheet} uses t=\"s\" but the package has no xl/sharedStrings.xml part"
                    )));
                }
                let text = v.text_content();
                let idx: usize = text.trim().parse().map_err(|_| {
                    xlsx_malformed(format!(
                        "cell {reference} in sheet {sheet} has unparseable shared-string index {text:?}"
                    ))
                })?;
                let s = shared_strings.get(idx).ok_or_else(|| {
                    xlsx_malformed(format!(
                        "cell {reference} in sheet {sheet} references shared string {idx}, but the shared-strings table has {} entries",
                        shared_strings.len()
                    ))
                })?;
                Ok(Some(Value::Text(s.clone())))
            }
        },
        "str" => Ok(v.map(|v| Value::Text(v.text_content()))),
        "b" => match v {
            None => Ok(None),
            Some(v) => match v.text_content().trim() {
                "1" | "true" => Ok(Some(Value::Bool(true))),
                "0" | "false" => Ok(Some(Value::Bool(false))),
                other => Err(xlsx_malformed(format!(
                    "cell {reference} in sheet {sheet} has unparseable boolean value {other:?}"
                ))),
            },
        },
        "e" => Ok(v.map(|v| Value::Error(v.text_content()))),
        "inlineStr" => Ok(is.map(|is| Value::Text(is.string_text()))),
        other => Err(XlsxImportError::UnsupportedCellType {
            sheet: sheet.to_string(),
            reference: reference.to_string(),
            cell_type: other.to_string(),
        }),
    }
}

/// Parse one worksheet part's root into a [`Sheet`].
fn xlsx_parse_sheet(
    root: &XlsxXmlElement,
    part: &str,
    sheet_name: &str,
    shared_strings: &[String],
    shared_present: bool,
    styles: Option<&XlsxStyles>,
    warnings: &mut Vec<XlsxImportWarning>,
) -> std::result::Result<Sheet, XlsxImportError> {
    if root.local() != "worksheet" {
        return Err(xlsx_malformed(format!(
            "part {part} for sheet {sheet_name} has root <{}>, not <worksheet>",
            root.local()
        )));
    }
    let mut sheet = Sheet::new(sheet_name);
    let mut merges: Vec<(String, RangeRef)> = Vec::new();
    for child in root.child_elements() {
        match child.local() {
            "sheetData" => {
                let mut next_row: u32 = 0;
                for row_el in child.child_elements().filter(|e| e.local() == "row") {
                    let row_idx = match row_el.attr("r") {
                        Some(r) => {
                            let n: u32 = r.parse().map_err(|_| {
                                xlsx_malformed(format!(
                                    "sheet {sheet_name} has a row with unparseable r={r:?}"
                                ))
                            })?;
                            if n == 0 {
                                return Err(xlsx_malformed(format!(
                                    "sheet {sheet_name} has a row with r=\"0\""
                                )));
                            }
                            n - 1
                        }
                        None => next_row,
                    };
                    next_row = row_idx.saturating_add(1);
                    let mut next_col: u32 = 0;
                    for cell_el in row_el.child_elements().filter(|e| e.local() == "c") {
                        let (row, col) = match cell_el.attr("r") {
                            Some(text) => {
                                let a = parse_a1(text).map_err(|e| {
                                    xlsx_malformed(format!(
                                        "sheet {sheet_name} has a cell with bad r={text:?}: {e}"
                                    ))
                                })?;
                                if a.sheet.is_some() {
                                    return Err(xlsx_malformed(format!(
                                        "sheet {sheet_name} has a cell with sheet-qualified r={text:?}"
                                    )));
                                }
                                (a.row, a.col)
                            }
                            None => (row_idx, next_col),
                        };
                        next_col = col.saturating_add(1);
                        let reference =
                            format!("{}{}", col_to_letters(col), row + 1);
                        let cell_type = cell_el.attr("t").unwrap_or("n");
                        let style_index = match cell_el.attr("s") {
                            Some(text) => Some(text.parse::<u32>().map_err(|_| {
                                xlsx_malformed(format!(
                                    "cell {reference} in sheet {sheet_name} has unparseable style index s={text:?}"
                                ))
                            })?),
                            None => None,
                        };
                        let f_el = cell_el.child("f");
                        let v_el = cell_el.child("v");
                        let is_el = cell_el.child("is");
                        let cell: Option<Cell> = if let Some(f) = f_el {
                            if let Some(ft) = f.attr("t") {
                                return Err(XlsxImportError::UnsupportedConstruct {
                                    construct: format!(
                                        "<f t=\"{ft}\"> formula in cell {reference} of sheet {sheet_name} (shared, array and data-table formulas are defined relative to state the model does not carry)"
                                    ),
                                });
                            }
                            let text = f.text_content();
                            if text.is_empty() {
                                return Err(xlsx_malformed(format!(
                                    "cell {reference} in sheet {sheet_name} has an empty <f>"
                                )));
                            }
                            let cached = xlsx_cell_value(
                                cell_type,
                                v_el,
                                is_el,
                                shared_strings,
                                shared_present,
                                sheet_name,
                                &reference,
                            )?;
                            Some(Cell::Formula(format!("={text}"), cached))
                        } else {
                            match xlsx_cell_value(
                                cell_type,
                                v_el,
                                is_el,
                                shared_strings,
                                shared_present,
                                sheet_name,
                                &reference,
                            )? {
                                Some(Value::Number(n)) => Some(Cell::Number(n)),
                                Some(Value::Text(s)) => Some(Cell::Text(s)),
                                Some(Value::Bool(b)) => Some(Cell::Bool(b)),
                                Some(Value::Error(e)) => Some(Cell::Error(e)),
                                Some(Value::Empty) | None => None,
                            }
                        };
                        if let Some(cell) = cell {
                            if sheet.cells.insert((row, col), cell).is_some() {
                                return Err(xlsx_malformed(format!(
                                    "sheet {sheet_name} has two cells at {reference}"
                                )));
                            }
                        }
                        if let Some(index) = style_index {
                            if let Some(format) =
                                xlsx_resolve_format(styles, index, sheet_name, warnings)
                            {
                                sheet.formats.insert((row, col), format);
                            }
                        }
                    }
                }
            }
            "mergeCells" => {
                for mc in child.child_elements().filter(|e| e.local() == "mergeCell") {
                    let Some(range_text) = mc.attr("ref") else {
                        return Err(xlsx_malformed(format!(
                            "sheet {sheet_name} has a <mergeCell> without a ref"
                        )));
                    };
                    let range = parse_range(range_text).map_err(|e| {
                        xlsx_malformed(format!(
                            "sheet {sheet_name} has a <mergeCell> with bad ref {range_text:?}: {e}"
                        ))
                    })?;
                    merges.push((range_text.to_string(), range));
                }
            }
            name if XLSX_WARN_SHEET_ELEMENTS.contains(&name) => {
                xlsx_push_warning(
                    warnings,
                    XlsxImportWarning::IgnoredWorksheetElement {
                        sheet: sheet_name.to_string(),
                        element: name.to_string(),
                    },
                );
            }
            name if XLSX_SILENT_SHEET_ELEMENTS.contains(&name) => {}
            name => {
                xlsx_push_warning(
                    warnings,
                    XlsxImportWarning::IgnoredWorksheetElement {
                        sheet: sheet_name.to_string(),
                        element: name.to_string(),
                    },
                );
            }
        }
    }
    // Merged ranges, now that every cell is known: a value in a
    // non-anchor cell would be silently dropped by importing the
    // merge away, so it refuses; an all-empty tail loses nothing
    // the model could hold and imports with a warning.
    for (range_text, range) in &merges {
        for (row, col) in range.iter_coords() {
            if (row, col) == (range.start_row, range.start_col) {
                continue;
            }
            if let Some(cell) = sheet.get(row, col) {
                if !matches!(cell, Cell::Empty) {
                    return Err(XlsxImportError::UnsupportedConstruct {
                        construct: format!(
                            "mergeCells {range_text} in sheet {sheet_name}: non-anchor cell {}{} holds a value, which importing the merge would silently drop",
                            col_to_letters(col),
                            row + 1
                        ),
                    });
                }
            }
        }
        xlsx_push_warning(
            warnings,
            XlsxImportWarning::MergedCells {
                sheet: sheet_name.to_string(),
                range: range_text.clone(),
            },
        );
    }
    Ok(sheet)
}

/// Import a `.xlsx` package (SpreadsheetML) into a [`Workbook`] —
/// the mirror of [`to_xlsx`]. See the section docs above for the
/// inverse mapping and the full warning/refusal taxonomy. STORED
/// and DEFLATE packages import (DEFLATE is Excel's default
/// output); other compression methods refuse typed, naming the
/// entry.
pub fn from_xlsx(bytes: &[u8]) -> std::result::Result<XlsxImport, XlsxImportError> {
    let parts = il_zip::zip_read(bytes)?;
    let find = |name: &str| {
        parts.iter().find(|(n, _)| n == name).map(|(_, d)| d.as_slice())
    };
    let mut consumed: std::collections::HashSet<String> = [
        "[Content_Types].xml",
        "_rels/.rels",
        "xl/workbook.xml",
        "xl/_rels/workbook.xml.rels",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    // --- workbook.xml (required) ----------------------------------
    let workbook_bytes = find("xl/workbook.xml").ok_or(XlsxImportError::MissingWorkbookXml)?;
    let workbook_root = xlsx_parse_part(workbook_bytes, "xl/workbook.xml")?;
    if workbook_root.local() != "workbook" {
        return Err(xlsx_malformed(format!(
            "xl/workbook.xml has root <{}>, not <workbook>",
            workbook_root.local()
        )));
    }

    // --- workbook relationships -----------------------------------
    let mut rels: HashMap<String, XlsxRel> = HashMap::new();
    if let Some(rels_bytes) = find("xl/_rels/workbook.xml.rels") {
        let rels_root = xlsx_parse_part(rels_bytes, "xl/_rels/workbook.xml.rels")?;
        if rels_root.local() != "Relationships" {
            return Err(xlsx_malformed(format!(
                "xl/_rels/workbook.xml.rels has root <{}>, not <Relationships>",
                rels_root.local()
            )));
        }
        for rel in rels_root.child_elements().filter(|e| e.local() == "Relationship") {
            if let (Some(id), Some(target)) = (rel.attr("Id"), rel.attr("Target")) {
                rels.insert(
                    id.to_string(),
                    XlsxRel {
                        rel_type: rel.attr("Type").unwrap_or("").to_string(),
                        target: target.to_string(),
                    },
                );
            }
        }
    }

    // --- shared strings (optional part) ---------------------------
    let shared_present = find("xl/sharedStrings.xml").is_some();
    let mut shared_strings: Vec<String> = Vec::new();
    if let Some(sst_bytes) = find("xl/sharedStrings.xml") {
        consumed.insert("xl/sharedStrings.xml".to_string());
        let sst_root = xlsx_parse_part(sst_bytes, "xl/sharedStrings.xml")?;
        if sst_root.local() != "sst" {
            return Err(xlsx_malformed(format!(
                "xl/sharedStrings.xml has root <{}>, not <sst>",
                sst_root.local()
            )));
        }
        for si in sst_root.child_elements().filter(|e| e.local() == "si") {
            shared_strings.push(si.string_text());
        }
    }

    // --- styles (optional part) -----------------------------------
    let mut styles: Option<XlsxStyles> = None;
    if let Some(styles_bytes) = find("xl/styles.xml") {
        consumed.insert("xl/styles.xml".to_string());
        let styles_root = xlsx_parse_part(styles_bytes, "xl/styles.xml")?;
        if styles_root.local() != "styleSheet" {
            return Err(xlsx_malformed(format!(
                "xl/styles.xml has root <{}>, not <styleSheet>",
                styles_root.local()
            )));
        }
        let mut parsed = XlsxStyles { custom: HashMap::new(), xfs: Vec::new() };
        if let Some(num_fmts) = styles_root.child("numFmts") {
            for nf in num_fmts.child_elements().filter(|e| e.local() == "numFmt") {
                if let (Some(id), Some(code)) = (nf.attr("numFmtId"), nf.attr("formatCode")) {
                    if let Ok(id) = id.parse::<u32>() {
                        parsed.custom.insert(id, code.to_string());
                    }
                }
            }
        }
        if let Some(cell_xfs) = styles_root.child("cellXfs") {
            for xf in cell_xfs.child_elements().filter(|e| e.local() == "xf") {
                let id = xf.attr("numFmtId").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
                parsed.xfs.push(id);
            }
        }
        styles = Some(parsed);
    }

    // --- workbook-level warnings ----------------------------------
    let mut warnings: Vec<XlsxImportWarning> = Vec::new();
    for child in workbook_root.child_elements() {
        match child.local() {
            "definedNames" => {
                for dn in child.child_elements().filter(|e| e.local() == "definedName") {
                    xlsx_push_warning(
                        &mut warnings,
                        XlsxImportWarning::DefinedName {
                            name: dn.attr("name").unwrap_or("(unnamed)").to_string(),
                        },
                    );
                }
            }
            "externalReferences" => {
                xlsx_push_warning(&mut warnings, XlsxImportWarning::ExternalLinks);
            }
            _ => {}
        }
    }

    // --- sheets, in workbook order --------------------------------
    let sheets_el = workbook_root.child("sheets").ok_or_else(|| {
        xlsx_malformed("xl/workbook.xml has no <sheets> element")
    })?;
    let mut sheets: Vec<Sheet> = Vec::new();
    for sheet_el in sheets_el.child_elements().filter(|e| e.local() == "sheet") {
        let name = sheet_el
            .attr("name")
            .ok_or_else(|| xlsx_malformed("xl/workbook.xml has a <sheet> without a name"))?
            .to_string();
        let rid = sheet_el.attr("r:id").ok_or_else(|| {
            xlsx_malformed(format!("sheet {name} in xl/workbook.xml has no r:id"))
        })?;
        let Some(rel) = rels.get(rid) else {
            return Err(XlsxImportError::MissingWorksheetPart {
                sheet: name,
                target: format!("unresolved relationship {rid}"),
            });
        };
        let part_name = xlsx_part_name(&rel.target);
        if !rel.rel_type.ends_with("/worksheet") {
            // A chart sheet, dialog sheet or similar listed in the
            // workbook: it holds no cells. Named once here; the
            // part is marked consumed so the scan below does not
            // name it twice.
            consumed.insert(part_name.clone());
            xlsx_push_warning(
                &mut warnings,
                XlsxImportWarning::IgnoredPart { part: part_name },
            );
            continue;
        }
        let Some(part_bytes) = find(&part_name) else {
            return Err(XlsxImportError::MissingWorksheetPart {
                sheet: name,
                target: part_name,
            });
        };
        consumed.insert(part_name.clone());
        let sheet_root = xlsx_parse_part(part_bytes, &part_name)?;
        let sheet = xlsx_parse_sheet(
            &sheet_root,
            &part_name,
            &name,
            &shared_strings,
            shared_present,
            styles.as_ref(),
            &mut warnings,
        )?;
        sheets.push(sheet);
    }
    if sheets.is_empty() {
        return Err(xlsx_malformed("xl/workbook.xml lists no worksheets"));
    }

    // --- every part the importer did not consume ------------------
    for (name, _) in &parts {
        if !consumed.contains(name) {
            xlsx_push_warning(
                &mut warnings,
                XlsxImportWarning::IgnoredPart { part: name.clone() },
            );
        }
    }

    Ok(XlsxImport { workbook: Workbook { sheets }, warnings })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const EPS: f64 = 1e-9; // floats are compared with an epsilon, never ==

    fn assert_num(v: Value, expected: f64) {
        match v {
            Value::Number(n) => assert!((n - expected).abs() < EPS, "expected {expected}, got {n}"),
            other => panic!("expected number {expected}, got {other:?}"),
        }
    }

    fn assert_err(v: Value, code: &str) {
        assert_eq!(v, Value::Error(code.to_string()));
    }

    fn addr(sheet: &str, row: u32, col: u32) -> CellAddr {
        CellAddr { sheet: sheet.to_string(), row, col }
    }

    fn set(wb: &mut Workbook, sheet: &str, a1: &str, cell: Cell) -> BTreeSet<CellAddr> {
        let r = parse_a1(a1).unwrap();
        wb.set_cell(sheet, r.row, r.col, cell).unwrap()
    }

    fn val(wb: &Workbook, sheet: &str, a1: &str) -> Value {
        let r = parse_a1(a1).unwrap();
        wb.value(sheet, r.row, r.col)
    }

    fn formula(wb: &mut Workbook, sheet: &str, a1: &str, src: &str) {
        set(wb, sheet, a1, Cell::formula(src));
    }

    #[test]
    fn a1_ref_parse_format_round_trip() {
        for text in ["A1", "Z26", "AA10", "$A$1", "A$1", "$B7", "Sheet2!A1", "'My Sheet'!B$2", "'O''Brien'!C3"] {
            let r = parse_a1(text).unwrap();
            assert_eq!(format_a1(&r), text, "round trip failed for {text}");
            assert_eq!(parse_a1(&format_a1(&r)).unwrap(), r);
        }
        let r = parse_a1("b12").unwrap(); // case-insensitive columns
        assert_eq!((r.row, r.col), (11, 1));
        assert_eq!(format_a1(&r), "B12");
        assert_eq!(col_to_letters(27), "AB");
        assert_eq!(letters_to_col("AB").unwrap(), 27);
        // Invalid refs are typed errors, never panics.
        assert!(matches!(parse_a1("1A"), Err(SheetsError::InvalidRef(_))));
        assert!(matches!(parse_a1("A0"), Err(SheetsError::InvalidRef(_))));
        assert!(matches!(parse_a1(""), Err(SheetsError::InvalidRef(_))));
        // Ranges normalize their corners.
        let rg = parse_range("B9:A1").unwrap();
        assert_eq!((rg.start_row, rg.start_col, rg.end_row, rg.end_col), (0, 0, 8, 1));
        let rg2 = parse_range("Sheet2!A1:B2").unwrap();
        assert_eq!(rg2.sheet.as_deref(), Some("Sheet2"));
        assert_eq!(rg2.iter_coords().count(), 4);
    }

    #[test]
    fn arithmetic_precedence_and_parens() {
        let wb = Workbook::new();
        let ev = |s: &str| evaluate_formula(&wb, "Sheet1", s).unwrap();
        assert_num(ev("=2+3*4"), 14.0);
        assert_num(ev("=(2+3)*4"), 20.0);
        assert_num(ev("=2^3^2"), 512.0); // ^ is right-associative
        assert_num(ev("=-2^2"), -4.0); // unary minus binds looser than ^
        assert_num(ev("=7/2"), 3.5);
        assert_num(ev("=50%+1"), 1.5); // postfix % is percent
        assert_num(ev("=10-2-3"), 5.0);
        assert_num(ev("=ROUND(2.5,0)"), 3.0); // half away from zero
        assert_num(ev("=ROUND(3.14159,2)"), 3.14);
        assert_num(ev("=ABS(-7)"), 7.0);
        assert_num(ev("=2^-1"), 0.5);
    }

    #[test]
    fn range_sum_avg_min_max_count() {
        let mut wb = Workbook::new();
        for (i, n) in [1.0, 2.0, 3.0, 4.0].iter().enumerate() {
            wb.set_cell("Sheet1", i as u32, 0, Cell::Number(*n)).unwrap();
        }
        set(&mut wb, "Sheet1", "A5", Cell::Text("label".into()));
        let ev = |wb: &Workbook, s: &str| evaluate_formula(wb, "Sheet1", s).unwrap();
        assert_num(ev(&wb, "=SUM(A1:A4)"), 10.0);
        assert_num(ev(&wb, "=AVERAGE(A1:A4)"), 2.5);
        assert_num(ev(&wb, "=MIN(A1:A4)"), 1.0);
        assert_num(ev(&wb, "=MAX(A1:A4)"), 4.0);
        assert_num(ev(&wb, "=COUNT(A1:A5)"), 4.0); // text ignored
        assert_num(ev(&wb, "=COUNTA(A1:A5)"), 5.0); // text counted
        assert_num(ev(&wb, "=SUM(A1:A5)"), 10.0); // text ignored by SUM too
        assert_err(ev(&wb, "=AVERAGE(C1:C3)"), ERR_DIV0); // no numbers
        assert_num(ev(&wb, "=MIN(C1:C3)"), 0.0); // Excel: MIN of nothing is 0
    }

    #[test]
    fn if_and_or_not_logic() {
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(10.0)).unwrap();
        let ev = |s: &str| evaluate_formula(&wb, "Sheet1", s).unwrap();
        assert_eq!(ev("=IF(A1>5,\"big\",\"small\")"), Value::Text("big".into()));
        assert_eq!(ev("=IF(A1>50,\"big\",\"small\")"), Value::Text("small".into()));
        assert_eq!(ev("=AND(TRUE,1=1)"), Value::Bool(true));
        assert_eq!(ev("=AND(TRUE,FALSE)"), Value::Bool(false));
        assert_eq!(ev("=OR(FALSE,2>1)"), Value::Bool(true));
        assert_eq!(ev("=NOT(FALSE)"), Value::Bool(true));
        assert_eq!(ev("=NOT(AND(TRUE,TRUE))"), Value::Bool(false));
        // IF is lazy: the untaken branch's error never poisons.
        assert_num(ev("=IF(TRUE,1,1/0)"), 1.0);
        assert_num(ev("=IF(FALSE,1/0,2)"), 2.0);
        // ...but an error in the condition propagates.
        assert_err(ev("=IF(1/0,1,2)"), ERR_DIV0);
    }

    #[test]
    fn concat_and_comparison() {
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(42.0)).unwrap();
        let ev = |s: &str| evaluate_formula(&wb, "Sheet1", s).unwrap();
        assert_eq!(ev("=\"foo\"&\"bar\""), Value::Text("foobar".into()));
        assert_eq!(ev("=A1&\"!\""), Value::Text("42!".into()));
        assert_eq!(ev("=\"n=\"&1.5"), Value::Text("n=1.5".into()));
        assert_eq!(ev("=1<2"), Value::Bool(true));
        assert_eq!(ev("=3>=3"), Value::Bool(true));
        assert_eq!(ev("=1<>2"), Value::Bool(true));
        assert_eq!(ev("=2<=1"), Value::Bool(false));
        assert_eq!(ev("=\"Apple\"=\"apple\""), Value::Bool(true)); // case-insensitive
        assert_eq!(ev("=A1=42"), Value::Bool(true));
        assert_eq!(ev("=A1=\"42\""), Value::Bool(false)); // no cross-type equality
    }

    #[test]
    fn error_propagation_div_zero_and_value() {
        let mut wb = Workbook::new();
        formula(&mut wb, "Sheet1", "A1", "=1/0");
        assert_err(val(&wb, "Sheet1", "A1"), ERR_DIV0);
        formula(&mut wb, "Sheet1", "B1", "=A1+1");
        assert_err(val(&wb, "Sheet1", "B1"), ERR_DIV0); // poisoned by A1
        formula(&mut wb, "Sheet1", "C1", "=\"x\"+1");
        assert_err(val(&wb, "Sheet1", "C1"), ERR_VALUE); // strict: no string coercion
        formula(&mut wb, "Sheet1", "D1", "=C1*2");
        assert_err(val(&wb, "Sheet1", "D1"), ERR_VALUE); // poisoned by C1
        formula(&mut wb, "Sheet1", "E1", "=Missing!A1");
        assert_err(val(&wb, "Sheet1", "E1"), ERR_REF); // unknown sheet
        // An explicit error cell behaves the same way.
        set(&mut wb, "Sheet1", "F1", Cell::Error(ERR_DIV0.to_string()));
        formula(&mut wb, "Sheet1", "G1", "=F1+1");
        assert_err(val(&wb, "Sheet1", "G1"), ERR_DIV0);
    }

    #[test]
    fn cycle_detection_marks_cycle_and_dependents() {
        let mut wb = Workbook::new();
        formula(&mut wb, "Sheet1", "A1", "=B1+1");
        formula(&mut wb, "Sheet1", "B1", "=A1+1"); // closes the cycle
        assert_err(val(&wb, "Sheet1", "A1"), ERR_CYCLE);
        assert_err(val(&wb, "Sheet1", "B1"), ERR_CYCLE);
        formula(&mut wb, "Sheet1", "C1", "=A1+1"); // dependent of the cycle
        assert_err(val(&wb, "Sheet1", "C1"), ERR_CYCLE);
        // Self-reference is a cycle of one.
        formula(&mut wb, "Sheet1", "D1", "=D1");
        assert_err(val(&wb, "Sheet1", "D1"), ERR_CYCLE);
        // Breaking the cycle restores real values on the next edit.
        wb.set_cell("Sheet1", 0, 1, Cell::Number(41.0)).unwrap(); // B1 := 41
        assert_num(val(&wb, "Sheet1", "A1"), 42.0);
        assert_num(val(&wb, "Sheet1", "C1"), 43.0);
    }

    #[test]
    fn cross_sheet_reference() {
        let mut wb = Workbook::new();
        wb.add_sheet("Data");
        wb.set_cell("Data", 0, 0, Cell::Number(41.0)).unwrap();
        formula(&mut wb, "Sheet1", "A1", "=Data!A1+1");
        assert_num(val(&wb, "Sheet1", "A1"), 42.0);
        formula(&mut wb, "Sheet1", "A2", "='Data'!A1*2");
        assert_num(val(&wb, "Sheet1", "A2"), 82.0);
        formula(&mut wb, "Sheet1", "A3", "=SUM(Data!A1:A1, 8)");
        assert_num(val(&wb, "Sheet1", "A3"), 49.0);
        // Sheet names containing digits are still sheet prefixes.
        wb.add_sheet("Nums2");
        wb.set_cell("Nums2", 0, 0, Cell::Number(5.0)).unwrap();
        formula(&mut wb, "Sheet1", "A4", "=Nums2!A1+1");
        assert_num(val(&wb, "Sheet1", "A4"), 6.0);
        // Editing the source sheet recalcs the dependent cross-sheet.
        let changed = wb.set_cell("Data", 0, 0, Cell::Number(100.0)).unwrap();
        assert!(changed.contains(&addr("Sheet1", 0, 0)));
        assert_num(val(&wb, "Sheet1", "A1"), 101.0);
    }

    #[test]
    fn incremental_recalc_reports_changed_set() {
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(1.0)).unwrap(); // A1
        formula(&mut wb, "Sheet1", "B1", "=A1*2");
        formula(&mut wb, "Sheet1", "C1", "=B1+1");
        formula(&mut wb, "Sheet1", "D1", "=5*5"); // independent formula
        formula(&mut wb, "Sheet1", "E1", "=A1*0"); // dependent, value pinned at 0
        let changed = wb.set_cell("Sheet1", 0, 0, Cell::Number(2.0)).unwrap();
        let expected: BTreeSet<CellAddr> = [addr("Sheet1", 0, 0), addr("Sheet1", 0, 1), addr("Sheet1", 0, 2)]
            .into_iter()
            .collect();
        assert_eq!(changed, expected);
        // E1 was recomputed but its value did not change, so it is not
        // in the changed set; D1 was not recomputed at all.
        assert_num(val(&wb, "Sheet1", "B1"), 4.0);
        assert_num(val(&wb, "Sheet1", "C1"), 5.0);
        assert_num(val(&wb, "Sheet1", "E1"), 0.0);
        // A no-op edit changes nothing.
        let changed2 = wb.set_cell("Sheet1", 0, 0, Cell::Number(2.0)).unwrap();
        assert!(changed2.is_empty(), "no-op edit reported changes: {changed2:?}");
    }

    #[test]
    fn csv_round_trip_values() {
        let text = "name,qty,price\r\n\"Widget, Pro\",3,1.5\r\nplain,10,2\r\n\"say \"\"hi\"\"\",,0.25\r\n";
        let sheet = import_csv(text, "Import").unwrap();
        assert_eq!(sheet.value(0, 0), Value::Text("name".into()));
        assert_num(sheet.value(1, 1), 3.0);
        assert_num(sheet.value(1, 2), 1.5);
        assert_eq!(sheet.value(1, 0), Value::Text("Widget, Pro".into()));
        assert_eq!(sheet.value(3, 0), Value::Text("say \"hi\"".into()));
        assert_eq!(sheet.value(3, 1), Value::Empty); // empty field stays sparse
        let exported = export_csv(&sheet);
        let sheet2 = import_csv(&exported, "Import").unwrap();
        assert_eq!(sheet.cells.len(), sheet2.cells.len());
        for (k, cell) in &sheet.cells {
            assert_eq!(sheet2.get(k.0, k.1), Some(cell), "cell {k:?} did not round-trip via:\n{exported}");
        }
        // Formula cells export as cached values, never as source.
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(2.0)).unwrap();
        formula(&mut wb, "Sheet1", "B1", "=A1*3");
        let csv = export_csv(wb.sheet("Sheet1").unwrap());
        assert!(csv.starts_with("2,6"), "unexpected csv: {csv:?}");
        assert!(!csv.contains("A1*3"));
    }

    #[test]
    fn unsupported_function_typed_error() {
        let wb = Workbook::new();
        match evaluate_formula(&wb, "Sheet1", "=VLOOKUP(A1,1,1)") {
            Err(SheetsError::UnsupportedFunction(name)) => assert_eq!(name, "VLOOKUP"),
            other => panic!("expected typed UnsupportedFunction, got {other:?}"),
        }
        // Case-insensitive, and nested inside a supported call too.
        assert!(matches!(
            evaluate_formula(&wb, "Sheet1", "=sum(1, frobnicate(2))"),
            Err(SheetsError::UnsupportedFunction(_))
        ));
        // In a workbook the same formula lands as #NAME?, never 0.
        let mut wb2 = Workbook::new();
        formula(&mut wb2, "Sheet1", "A1", "=VLOOKUP(1,1,1)");
        assert_err(val(&wb2, "Sheet1", "A1"), ERR_NAME);
    }

    fn coord(a1: &str) -> (u32, u32) {
        let r = parse_a1(a1).unwrap();
        (r.row, r.col)
    }

    fn formula_src(wb: &Workbook, sheet: &str, a1: &str) -> String {
        let r = parse_a1(a1).unwrap();
        match wb.sheet(sheet).unwrap().get(r.row, r.col) {
            Some(Cell::Formula(src, _)) => src.clone(),
            other => panic!("expected a formula at {a1}, got {other:?}"),
        }
    }

    #[test]
    fn adjust_formula_anchor_combinations() {
        // The task's canonical example: one right, one down.
        assert_eq!(adjust_formula("=A1+B$2+$C3", 1, 1).unwrap(), "=B2+C$2+$C4");
        // All four anchor combinations under the same displacement.
        assert_eq!(adjust_formula("=A1", 1, 1).unwrap(), "=B2");
        assert_eq!(adjust_formula("=$A1", 1, 1).unwrap(), "=$A2");
        assert_eq!(adjust_formula("=A$1", 1, 1).unwrap(), "=B$1");
        assert_eq!(adjust_formula("=$A$1", 1, 1).unwrap(), "=$A$1");
        // Negative and zero displacements; anchored parts never move,
        // so they can never be shifted off the grid either.
        assert_eq!(adjust_formula("=C3", -1, -2).unwrap(), "=B1");
        assert_eq!(adjust_formula("=C3", 0, 0).unwrap(), "=C3");
        assert_eq!(adjust_formula("=$A$1", -5, -5).unwrap(), "=$A$1");
        assert_eq!(adjust_formula("=$A2", -1, 1).unwrap(), "=$A3");
        // Function names, operators and literals render back
        // untouched; only the references move.
        assert_eq!(
            adjust_formula("=SUM(A1,MAX(B2,3))*2-50%", 1, 0).unwrap(),
            "=SUM(B1,MAX(C2,3))*2-50%"
        );
        // An unsupported function name is preserved verbatim and the
        // adjusted formula still fails typed, never silently.
        assert_eq!(adjust_formula("=VLOOKUP(A1)", 1, 1).unwrap(), "=VLOOKUP(B2)");
        let wb = Workbook::new();
        assert!(matches!(
            evaluate_formula(&wb, "Sheet1", &adjust_formula("=VLOOKUP(A1)", 1, 1).unwrap()),
            Err(SheetsError::UnsupportedFunction(_))
        ));
        // A formula that does not parse is a typed error.
        assert!(matches!(adjust_formula("=A1+", 1, 1), Err(SheetsError::FormulaParse(_))));
    }

    #[test]
    fn adjust_formula_ranges_cross_sheet_and_literals() {
        // Both range endpoints adjust independently.
        assert_eq!(adjust_formula("=SUM(A1:B2)", 1, 2).unwrap(), "=SUM(B3:C4)");
        assert_eq!(adjust_formula("=SUM($A1:B$2)", 1, 1).unwrap(), "=SUM($A2:C$2)");
        // Range anchors survive a parse/render round trip.
        assert_eq!(format_range(&parse_range("$A1:B$2").unwrap()), "$A1:B$2");
        assert_eq!(format_range(&parse_range("Sheet2!$A$1:B2").unwrap()), "Sheet2!$A$1:B2");
        // A sheet qualifier is never shifted; its cell parts adjust
        // by exactly the rule an unqualified reference follows.
        assert_eq!(adjust_formula("=Data!A1+1", 1, 1).unwrap(), "=Data!B2+1");
        assert_eq!(adjust_formula("='My Sheet'!$A1", 2, 3).unwrap(), "='My Sheet'!$A4");
        assert_eq!(adjust_formula("=SUM(Data!A1:A2)", 1, 0).unwrap(), "=SUM(Data!B1:B2)");
        // String literals are never adjusted, even when their
        // content looks exactly like a reference (quotes included).
        assert_eq!(adjust_formula("=\"A1\"&A1", 1, 1).unwrap(), "=\"A1\"&B2");
        assert_eq!(
            adjust_formula("=\"B2 \"\"x\"\"\"&B2", 1, 0).unwrap(),
            "=\"B2 \"\"x\"\"\"&C2"
        );
    }

    #[test]
    fn adjust_formula_off_grid_becomes_ref_error() {
        // One column left from column A, or one row up from row 1,
        // destroys the reference — the #REF! literal takes its place.
        assert_eq!(adjust_formula("=A1", -1, 0).unwrap(), "=#REF!");
        assert_eq!(adjust_formula("=A1", 0, -1).unwrap(), "=#REF!");
        assert_eq!(adjust_formula("=A1+B1", -1, 0).unwrap(), "=#REF!+A1");
        // A range with either endpoint off the grid is destroyed
        // as a whole.
        assert_eq!(adjust_formula("=SUM(A1:B2)", -1, 0).unwrap(), "=SUM(#REF!)");
        // The adjusted formula still parses and evaluates, through
        // the evaluator, to the engine's #REF! error value.
        assert!(parse_formula("=#REF!").is_ok());
        let wb = Workbook::new();
        assert_err(evaluate_formula(&wb, "Sheet1", "=#REF!").unwrap(), ERR_REF);
        assert_err(evaluate_formula(&wb, "Sheet1", "=#REF!+A1").unwrap(), ERR_REF);
        assert_err(evaluate_formula(&wb, "Sheet1", "=SUM(#REF!)").unwrap(), ERR_REF);
        // In a workbook, a copy that shifts a reference off the grid
        // lands as a formula evaluating to #REF!, and the error
        // propagates to its dependents like any other error value.
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(7.0)).unwrap(); // A1
        formula(&mut wb, "Sheet1", "B1", "=A1*2");
        assert_num(val(&wb, "Sheet1", "B1"), 14.0);
        wb.copy_cell("Sheet1", coord("B1"), coord("A1")).unwrap();
        assert_eq!(formula_src(&wb, "Sheet1", "A1"), "=#REF!*2");
        assert_err(val(&wb, "Sheet1", "A1"), ERR_REF);
        assert_err(val(&wb, "Sheet1", "B1"), ERR_REF);
    }

    #[test]
    fn fill_range_adjusts_each_row_and_recalcs_dependents() {
        let mut wb = Workbook::new();
        for (i, n) in [10.0, 20.0, 30.0, 40.0].iter().enumerate() {
            wb.set_cell("Sheet1", i as u32, 0, Cell::Number(*n)).unwrap(); // A1:A4
        }
        formula(&mut wb, "Sheet1", "B1", "=A1*2");
        // A dependent entered BEFORE the fill, while B2 is still
        // empty: the fill must pick it up through the graph.
        formula(&mut wb, "Sheet1", "C2", "=B2+100");
        assert_num(val(&wb, "Sheet1", "C2"), 100.0);
        let changed = wb.fill_range("Sheet1", coord("B1"), coord("B2"), coord("B4")).unwrap();
        for a1 in ["B2", "B3", "B4"] {
            let r = parse_a1(a1).unwrap();
            assert!(changed.contains(&addr("Sheet1", r.row, r.col)), "{a1} missing from {changed:?}");
        }
        // Each filled cell holds its own row-adjusted formula and
        // evaluates against its own row's A value.
        assert_eq!(formula_src(&wb, "Sheet1", "B2"), "=A2*2");
        assert_eq!(formula_src(&wb, "Sheet1", "B3"), "=A3*2");
        assert_eq!(formula_src(&wb, "Sheet1", "B4"), "=A4*2");
        assert_num(val(&wb, "Sheet1", "B2"), 40.0);
        assert_num(val(&wb, "Sheet1", "B3"), 60.0);
        assert_num(val(&wb, "Sheet1", "B4"), 80.0);
        // The pre-existing dependent of a filled cell recalculated.
        assert_num(val(&wb, "Sheet1", "C2"), 140.0);
        // And filled cells stay first-class: a dependent entered
        // after the fill recalcs when the filled cell's input moves.
        formula(&mut wb, "Sheet1", "C3", "=B3+1");
        assert_num(val(&wb, "Sheet1", "C3"), 61.0);
        wb.set_cell("Sheet1", 2, 0, Cell::Number(100.0)).unwrap(); // A3
        assert_num(val(&wb, "Sheet1", "B3"), 200.0);
        assert_num(val(&wb, "Sheet1", "C3"), 201.0);
    }

    #[test]
    fn fill_and_copy_create_cycles_detected_like_hand_entered() {
        let mut wb = Workbook::new();
        formula(&mut wb, "Sheet1", "B1", "=A1+1"); // A1 empty: B1 = 1
        formula(&mut wb, "Sheet1", "A2", "=B2+1"); // B2 empty: A2 = 1
        assert_num(val(&wb, "Sheet1", "A2"), 1.0);
        // Copying B1 down one row turns its A1 reference into A2,
        // closing B2 -> A2 -> B2.
        wb.copy_cell("Sheet1", coord("B1"), coord("B2")).unwrap();
        assert_eq!(formula_src(&wb, "Sheet1", "B2"), "=A2+1");
        assert_err(val(&wb, "Sheet1", "B2"), ERR_CYCLE);
        assert_err(val(&wb, "Sheet1", "A2"), ERR_CYCLE);
        // The source cell is untouched and still evaluates.
        assert_num(val(&wb, "Sheet1", "B1"), 1.0);
    }

    #[test]
    fn copy_overwrites_verbatim_values_and_empty_clears_target_only() {
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(5.0)).unwrap(); // A1
        formula(&mut wb, "Sheet1", "B1", "=A1*3"); // 15
        formula(&mut wb, "Sheet1", "C1", "=A1*2"); // 10, the old target
        formula(&mut wb, "Sheet1", "D1", "=C1+1"); // 11, dependent of C1
        // Copy over the existing formula cell: it is replaced by the
        // adjusted source and its dependent updates.
        wb.copy_cell("Sheet1", coord("B1"), coord("C1")).unwrap();
        assert_eq!(formula_src(&wb, "Sheet1", "C1"), "=B1*3");
        assert_num(val(&wb, "Sheet1", "C1"), 45.0);
        assert_num(val(&wb, "Sheet1", "D1"), 46.0);
        // A non-formula source copies verbatim, again replacing the
        // target and updating its dependent.
        wb.copy_cell("Sheet1", coord("A1"), coord("C1")).unwrap();
        assert_eq!(wb.sheet("Sheet1").unwrap().get(0, 2), Some(&Cell::Number(5.0)));
        assert_num(val(&wb, "Sheet1", "D1"), 6.0);
        // A fill of a non-formula source is verbatim too.
        wb.fill_range("Sheet1", coord("A1"), coord("E1"), coord("F1")).unwrap();
        assert_num(val(&wb, "Sheet1", "E1"), 5.0);
        assert_num(val(&wb, "Sheet1", "F1"), 5.0);
        // Copying an empty source clears the target it lands on —
        // and nothing it does not touch.
        wb.copy_cell("Sheet1", coord("Z9"), coord("D1")).unwrap();
        assert_eq!(wb.sheet("Sheet1").unwrap().get(0, 3), None);
        assert_eq!(val(&wb, "Sheet1", "D1"), Value::Empty);
        assert_num(val(&wb, "Sheet1", "C1"), 5.0);
        assert_num(val(&wb, "Sheet1", "B1"), 15.0);
        // Unknown sheets are typed errors on both grid operations.
        assert!(matches!(
            wb.copy_cell("Nope", coord("A1"), coord("A2")),
            Err(SheetsError::SheetNotFound(_))
        ));
        assert!(matches!(
            wb.fill_range("Nope", coord("A1"), coord("A2"), coord("A3")),
            Err(SheetsError::SheetNotFound(_))
        ));
    }

    #[test]
    fn number_format_stored_not_rendered() {
        // Named remainder: a format string is stored per cell; the
        // core never renders with it, and the value is untouched.
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(0.5)).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(0, 0, "0.00%");
        assert_eq!(wb.sheet("Sheet1").unwrap().format_of(0, 0), Some("0.00%"));
        assert_num(val(&wb, "Sheet1", "A1"), 0.5);
        assert_eq!(export_csv(wb.sheet("Sheet1").unwrap()), "0.5\r\n");
    }

    // -- Rendering (Lane L-121) ------------------------------------

    fn rendered(n: f64, fmt: &str) -> String {
        let r = render_value(&Value::Number(n), fmt);
        assert!(r.is_formatted(), "format {fmt} should be supported, got {r:?}");
        r.text().to_string()
    }

    #[test]
    fn render_general_and_plain_integer() {
        assert_eq!(rendered(42.0, "General"), "42");
        assert_eq!(rendered(42.5, "General"), "42.5");
        assert_eq!(rendered(42.5, ""), "42.5");
        assert_eq!(rendered(42.0, "0"), "42");
        assert_eq!(rendered(-42.0, "0"), "-42");
        assert_eq!(rendered(5.0, "000"), "005"); // 0 placeholders pad
    }

    #[test]
    fn render_fixed_decimals_half_away_from_zero() {
        // The rounding rule is the engine's own (ROUND documents
        // f64::round: half away from zero). 0.125 and 2.5 are exact
        // in binary, so these pin the rule, not float noise.
        assert_eq!(rendered(3.14159, "0.00"), "3.14");
        assert_eq!(rendered(0.125, "0.00"), "0.13");
        assert_eq!(rendered(2.5, "0"), "3");
        assert_eq!(rendered(-2.5, "0"), "-3");
        assert_eq!(rendered(0.5, "0"), "1");
        assert_eq!(rendered(3.0, "0.00"), "3.00");
        assert_eq!(rendered(-0.004, "0.00"), "-0.00");
    }

    #[test]
    fn render_thousands_grouping() {
        assert_eq!(rendered(1234567.0, "#,##0"), "1,234,567");
        assert_eq!(rendered(999.0, "#,##0"), "999");
        assert_eq!(rendered(1234.5, "#,##0.00"), "1,234.50");
        assert_eq!(rendered(-1234.5, "#,##0.00"), "-1,234.50");
        assert_eq!(rendered(1000000.0, "#,##0.00"), "1,000,000.00");
    }

    #[test]
    fn render_percent_scales_by_100() {
        // The one format string stored anywhere in this codebase
        // before this lane: "0.00%" (see the storage test above).
        assert_eq!(rendered(0.5, "0.00%"), "50.00%");
        assert_eq!(rendered(0.5, "0%"), "50%");
        assert_eq!(rendered(0.1234, "0.00%"), "12.34%"); // fractional value
        assert_eq!(rendered(0.126, "0%"), "13%");
        assert_eq!(rendered(-0.25, "0.00%"), "-25.00%");
        assert_eq!(rendered(1.0, "0.00%"), "100.00%");
    }

    #[test]
    fn render_currency_literals_come_from_the_format() {
        assert_eq!(rendered(1234.5, "$#,##0.00"), "$1,234.50");
        assert_eq!(rendered(-1234.5, "$#,##0.00"), "-$1,234.50");
        assert_eq!(rendered(3.5, "€0.00"), "€3.50");
        assert_eq!(rendered(1000.0, "\"USD\" #,##0"), "USD 1,000");
        assert_eq!(rendered(42.0, "£0"), "£42");
    }

    #[test]
    fn render_optional_fraction_digits_trim() {
        assert_eq!(rendered(3.0, "0.#"), "3");
        assert_eq!(rendered(3.25, "0.#"), "3.3"); // half away from zero
        assert_eq!(rendered(0.5, "#.00"), ".50"); // # suppresses a zero integer part
        assert_eq!(rendered(0.0, "#"), "");
    }

    #[test]
    fn render_unsupported_format_is_an_honest_fallback() {
        // None of these are in the supported grammar; each must
        // come back as the typed fallback carrying the general
        // form — distinguishable from an applied format, in the
        // spirit of UnsupportedFunction. Date formats head the
        // list: the model has no date value, serial, or epoch.
        for fmt in [
            "yyyy-mm-dd",
            "m/d/yyyy",
            "0.00E+00",
            "0.00;-0.00",
            "[Red]0.00",
            "# ?/?",
            "@",
            "0_);(0)",
        ] {
            let r = render_value(&Value::Number(0.5), fmt);
            assert!(!r.is_formatted(), "format {fmt} must not pretend to render");
            assert_eq!(
                r,
                RenderedValue::UnsupportedFormat { fallback: "0.5".to_string(), format: fmt.to_string() },
                "format {fmt}"
            );
            assert_eq!(r.text(), "0.5");
        }
    }

    #[test]
    fn render_non_numbers_ignore_the_format() {
        // Error, text, boolean, and empty values render as
        // themselves under any format — supported or not.
        for fmt in ["0.00", "$#,##0.00", "yyyy-mm-dd"] {
            assert_eq!(render_value(&Value::Error(ERR_DIV0.to_string()), fmt), RenderedValue::Formatted(ERR_DIV0.to_string()));
            assert_eq!(render_value(&Value::Text("hello".to_string()), fmt), RenderedValue::Formatted("hello".to_string()));
            assert_eq!(render_value(&Value::Bool(true), fmt), RenderedValue::Formatted("TRUE".to_string()));
            assert_eq!(render_value(&Value::Bool(false), fmt), RenderedValue::Formatted("FALSE".to_string()));
            assert_eq!(render_value(&Value::Empty, fmt), RenderedValue::Formatted(String::new()));
        }
    }

    #[test]
    fn render_non_finite_numbers_use_the_general_form() {
        assert_eq!(rendered(f64::NAN, "0.00"), "NaN");
        assert_eq!(rendered(f64::INFINITY, "#,##0.00"), "inf");
        assert_eq!(rendered(f64::NEG_INFINITY, "0%"), "-inf");
    }

    #[test]
    fn display_value_renders_a_stored_cell_format() {
        // Cell-level integration: the stored-format read path.
        // Rendering never touches the stored value or CSV export
        // (the storage test above still holds verbatim).
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(0.5)).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(0, 0, "0.00%");
        assert_eq!(wb.display_value("Sheet1", 0, 0), RenderedValue::Formatted("50.00%".to_string()));
        assert_eq!(wb.sheet("Sheet1").unwrap().display_value(0, 0).text(), "50.00%");
        assert_num(val(&wb, "Sheet1", "A1"), 0.5);
        assert_eq!(export_csv(wb.sheet("Sheet1").unwrap()), "0.5\r\n");
        // No stored format: the general form, still Formatted.
        wb.set_cell("Sheet1", 0, 1, Cell::Number(1234.5)).unwrap();
        assert_eq!(wb.display_value("Sheet1", 0, 1), RenderedValue::Formatted("1234.5".to_string()));
        // A stored unsupported format surfaces honestly at cell level.
        wb.sheet_mut("Sheet1").unwrap().set_format(0, 1, "yyyy-mm-dd");
        assert_eq!(
            wb.display_value("Sheet1", 0, 1),
            RenderedValue::UnsupportedFormat { fallback: "1234.5".to_string(), format: "yyyy-mm-dd".to_string() }
        );
        // A formula cell renders its cached (recalculated) value.
        wb.set_cell("Sheet1", 1, 0, Cell::formula("=A1*2")).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(1, 0, "#,##0.00");
        assert_eq!(wb.display_value("Sheet1", 1, 0).text(), "1.00");
        // A missing sheet renders as the empty cell's general form.
        assert_eq!(wb.display_value("Nope", 0, 0), RenderedValue::Formatted(String::new()));
    }
    // -----------------------------------------------------------------
    // XLSX export (Lane L-133): ZIP read-back + SpreadsheetML
    // mapping pins. The reader below is independent of the writer:
    // it parses the end-of-central-directory and the central
    // directory, walks each local header, and checks every stored
    // CRC against a recomputation via the shared `il-zip` crate
    // (whose crc32 is pinned to known vectors by the docs core's
    // unmodified suite).
    // -----------------------------------------------------------------

    fn xlsx_zip_read(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        fn u16le(b: &[u8], off: usize) -> u16 {
            u16::from_le_bytes([b[off], b[off + 1]])
        }
        fn u32le(b: &[u8], off: usize) -> u32 {
            u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
        }
        assert!(bytes.len() >= 22);
        let eocd = bytes.len() - 22; // the writer emits no archive comment
        assert_eq!(u32le(bytes, eocd), 0x0605_4b50, "EOCD signature");
        let count = u16le(bytes, eocd + 10) as usize;
        let cd_offset = u32le(bytes, eocd + 16) as usize;
        let mut out = Vec::new();
        let mut p = cd_offset;
        for _ in 0..count {
            assert_eq!(u32le(bytes, p), 0x0201_4b50, "central directory signature");
            assert_eq!(u16le(bytes, p + 10), 0, "method must be STORED");
            let crc = u32le(bytes, p + 16);
            let size = u32le(bytes, p + 20) as usize;
            let name_len = u16le(bytes, p + 28) as usize;
            let extra_len = u16le(bytes, p + 30) as usize;
            let comment_len = u16le(bytes, p + 32) as usize;
            let local_offset = u32le(bytes, p + 42) as usize;
            let name = String::from_utf8(bytes[p + 46..p + 46 + name_len].to_vec()).unwrap();
            assert_eq!(u32le(bytes, local_offset), 0x0403_4b50, "local header signature");
            let lname_len = u16le(bytes, local_offset + 26) as usize;
            let lextra_len = u16le(bytes, local_offset + 28) as usize;
            let data_start = local_offset + 30 + lname_len + lextra_len;
            let data = bytes[data_start..data_start + size].to_vec();
            assert_eq!(il_zip::crc32(&data), crc, "CRC mismatch for {name}");
            out.push((name, data));
            p += 46 + name_len + extra_len + comment_len;
        }
        out
    }

    fn xlsx_part<'a>(parts: &'a [(String, Vec<u8>)], name: &str) -> &'a str {
        let (_, data) = parts
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("part {name} missing from {:?}", parts.iter().map(|(n, _)| n).collect::<Vec<_>>()));
        std::str::from_utf8(data).unwrap()
    }

    fn xlsx_fixture_workbook() -> Workbook {
        let mut wb = Workbook::new();
        {
            let sh = wb.sheet_mut("Sheet1").unwrap();
            sh.cells.insert((0, 0), Cell::Number(42.0));
            sh.cells.insert((0, 1), Cell::Text("hello".to_string()));
            sh.cells.insert((0, 2), Cell::Text("hello".to_string())); // dedup pin
            sh.cells.insert((1, 0), Cell::Bool(true));
            sh.cells.insert((1, 1), Cell::Error(ERR_DIV0.to_string()));
            sh.cells.insert((1, 2), Cell::Text("a<b> & \"q\"".to_string()));
            sh.cells.insert((1, 3), Cell::Number(f64::INFINITY)); // non-finite pin
            sh.set_format(0, 0, "#,##0"); // built-in id 3
            sh.set_format(4, 0, "0.0"); // on a row whose only cell is Empty: never emitted
        }
        // Formulas go through set_cell so their caches are the
        // engine's own evaluation, exactly as in production use.
        wb.set_cell("Sheet1", 2, 0, Cell::Number(0.5)).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(2, 0, "0.00%"); // built-in id 10
        wb.set_cell("Sheet1", 2, 1, Cell::Number(1234.5)).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(2, 1, "$#,##0.00"); // custom id 164
        wb.set_cell("Sheet1", 2, 2, Cell::formula("=A1*2")).unwrap();
        wb.set_cell("Sheet1", 3, 0, Cell::formula("=1/0")).unwrap();
        wb.set_cell("Sheet1", 3, 1, Cell::formula("=\"a\"&\"b\"")).unwrap();
        {
            let sh = wb.sheet_mut("Sheet1").unwrap();
            // Never recalculated: inserted directly, cache stays
            // None, AFTER every set_cell above so nothing recalcs it.
            sh.cells.insert((3, 2), Cell::formula("=SUM(A1:A1)"));
            // An explicitly stored Empty cell: omitted on export.
            sh.cells.insert((4, 0), Cell::Empty);
        }
        wb.add_sheet("Data & <Co>");
        wb.set_cell("Data & <Co>", 0, 0, Cell::Text("x".to_string())).unwrap();
        wb.add_sheet("Q1/Q2: [Draft] Results 2026 Extra Long Name");
        wb
    }

    #[test]
    fn xlsx_parts_and_cell_mapping() {
        let bytes = to_xlsx(&xlsx_fixture_workbook());
        assert_eq!(&bytes[..2], b"PK");
        let parts = xlsx_zip_read(&bytes);
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "[Content_Types].xml",
                "_rels/.rels",
                "xl/workbook.xml",
                "xl/_rels/workbook.xml.rels",
                "xl/worksheets/sheet1.xml",
                "xl/worksheets/sheet2.xml",
                "xl/worksheets/sheet3.xml",
                "xl/sharedStrings.xml",
                "xl/styles.xml",
            ]
        );
        let content_types = xlsx_part(&parts, "[Content_Types].xml");
        assert!(content_types.contains("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"));
        assert!(content_types.contains("PartName=\"/xl/worksheets/sheet3.xml\""));
        let root_rels = xlsx_part(&parts, "_rels/.rels");
        assert!(root_rels.contains("Target=\"xl/workbook.xml\""));

        // Workbook: sheet names in order — plain, XML-escaped, and
        // sanitized (forbidden chars -> `_`, truncated to 31).
        let workbook_xml = xlsx_part(&parts, "xl/workbook.xml");
        assert!(workbook_xml.contains("<sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\"/>"));
        assert!(workbook_xml.contains("<sheet name=\"Data &amp; &lt;Co&gt;\" sheetId=\"2\" r:id=\"rId2\"/>"));
        assert!(workbook_xml.contains("<sheet name=\"Q1_Q2_ _Draft_ Results 2026 Ext\" sheetId=\"3\" r:id=\"rId3\"/>"));
        let wb_rels = xlsx_part(&parts, "xl/_rels/workbook.xml.rels");
        assert_eq!(wb_rels.matches("<Relationship ").count(), 5);
        assert!(wb_rels.contains("Target=\"sharedStrings.xml\""));
        assert!(wb_rels.contains("Target=\"styles.xml\""));

        let sheet1 = xlsx_part(&parts, "xl/worksheets/sheet1.xml");
        // Number with a built-in format: xf 1, plain <v>.
        assert!(sheet1.contains("<c r=\"A1\" s=\"1\"><v>42</v></c>"), "{sheet1}");
        // Text: shared strings, deduplicated to index 0 both times.
        assert!(sheet1.contains("<c r=\"B1\" t=\"s\"><v>0</v></c>"));
        assert!(sheet1.contains("<c r=\"C1\" t=\"s\"><v>0</v></c>"));
        // Bool and error literal forms.
        assert!(sheet1.contains("<c r=\"A2\" t=\"b\"><v>1</v></c>"));
        assert!(sheet1.contains("<c r=\"B2\" t=\"e\"><v>#DIV/0!</v></c>"));
        // Hostile text is a shared string (index 1), escaped there.
        assert!(sheet1.contains("<c r=\"C2\" t=\"s\"><v>1</v></c>"));
        // Non-finite number: the honest error form, never a number.
        assert!(sheet1.contains("<c r=\"D2\" t=\"e\"><v>#VALUE!</v></c>"));
        // Percent (built-in) and currency (custom) formatted numbers.
        assert!(sheet1.contains("<c r=\"A3\" s=\"2\"><v>0.5</v></c>"));
        assert!(sheet1.contains("<c r=\"B3\" s=\"3\"><v>1234.5</v></c>"));
        // Formula: <f> without the leading '=', cached <v> from the
        // engine's own evaluation (42 * 2).
        assert!(sheet1.contains("<c r=\"C3\"><f>A1*2</f><v>84</v></c>"));
        // Formula whose cached value is an error: t="e", <f> kept.
        assert!(sheet1.contains("<c r=\"A4\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>"));
        // Formula whose cached value is text: t="str", inline <v>.
        assert!(sheet1.contains("<c r=\"B4\" t=\"str\"><f>&quot;a&quot;&amp;&quot;b&quot;</f><v>ab</v></c>"));
        // Formula with no computable value: <f> only, no <v>, and
        // above all no fabricated 0.
        assert!(sheet1.contains("<c r=\"C4\"><f>SUM(A1:A1)</f></c>"));
        assert!(!sheet1.contains("<c r=\"C4\"><f>SUM(A1:A1)</f><v>"));
        // Sparse: the row holding only an Empty cell is omitted.
        assert!(!sheet1.contains("<row r=\"5\""), "{sheet1}");
        assert!(!sheet1.contains("r=\"A5\""));

        // Shared strings: 4 references (hello x2, hostile, x),
        // 3 unique, in first-appearance order.
        let sst = xlsx_part(&parts, "xl/sharedStrings.xml");
        assert!(sst.contains("count=\"4\" uniqueCount=\"3\""), "{sst}");
        assert!(sst.contains("<si><t>hello</t></si>"));
        assert!(sst.contains("<si><t>a&lt;b&gt; &amp; &quot;q&quot;</t></si>"));
        assert!(sst.contains("<si><t>x</t></si>"));
        assert!(sst.find("<t>hello</t>").unwrap() < sst.find("<t>a&lt;b&gt;").unwrap());

        // Styles: exactly one custom numFmt (the currency string,
        // verbatim, id 164); the built-ins need no numFmt entries;
        // cellXfs = default + the three used formats, in
        // first-appearance order. The format stored on the Empty
        // cell ("0.0") never reaches the package.
        let styles = xlsx_part(&parts, "xl/styles.xml");
        assert!(styles.contains("<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"$#,##0.00\"/></numFmts>"), "{styles}");
        assert!(styles.contains("<cellXfs count=\"4\">"));
        assert!(styles.contains("<xf numFmtId=\"3\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/>"));
        assert!(styles.contains("<xf numFmtId=\"10\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/>"));
        assert!(styles.contains("<xf numFmtId=\"164\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/>"));
        assert!(!styles.contains("formatCode=\"0.0\""));

        // The other sheets: sheet2 carries its text cell; sheet3 is
        // an empty (but present) worksheet part.
        let sheet2 = xlsx_part(&parts, "xl/worksheets/sheet2.xml");
        assert!(sheet2.contains("<c r=\"A1\" t=\"s\"><v>2</v></c>"));
        let sheet3 = xlsx_part(&parts, "xl/worksheets/sheet3.xml");
        assert!(sheet3.contains("<sheetData></sheetData>"));
    }

    #[test]
    fn xlsx_sheet_name_sanitization_and_collision_suffixes() {
        let mut wb = Workbook { sheets: vec![Sheet::new("A/B"), Sheet::new("A:B"), Sheet::new("")] };
        wb.set_cell("A/B", 0, 0, Cell::Number(1.0)).unwrap();
        let parts = xlsx_zip_read(&to_xlsx(&wb));
        let workbook_xml = xlsx_part(&parts, "xl/workbook.xml");
        // Both forbidden-char names sanitize to A_B; the second
        // takes the collision suffix. The empty name becomes Sheet.
        assert!(workbook_xml.contains("name=\"A_B\""), "{workbook_xml}");
        assert!(workbook_xml.contains("name=\"A_B (2)\""), "{workbook_xml}");
        assert!(workbook_xml.contains("name=\"Sheet\""), "{workbook_xml}");
    }

    #[test]
    fn xlsx_general_format_maps_to_builtin_zero_without_numfmt() {
        let mut wb = Workbook::new();
        wb.set_cell("Sheet1", 0, 0, Cell::Number(7.0)).unwrap();
        wb.sheet_mut("Sheet1").unwrap().set_format(0, 0, "General");
        let parts = xlsx_zip_read(&to_xlsx(&wb));
        let styles = xlsx_part(&parts, "xl/styles.xml");
        assert!(!styles.contains("<numFmts"), "{styles}");
        assert!(styles.contains("<cellXfs count=\"2\">"));
        assert!(styles.contains("<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"0\"/>"));
        let sheet1 = xlsx_part(&parts, "xl/worksheets/sheet1.xml");
        assert!(sheet1.contains("<c r=\"A1\" s=\"1\"><v>7</v></c>"));
        // No text anywhere: the shared-strings part is still
        // present, empty.
        let sst = xlsx_part(&parts, "xl/sharedStrings.xml");
        assert!(sst.contains("count=\"0\" uniqueCount=\"0\""));
    }

    #[test]
    fn xlsx_empty_workbook_is_a_valid_minimum_package() {
        let wb = Workbook::new();
        let parts = xlsx_zip_read(&to_xlsx(&wb));
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "[Content_Types].xml",
                "_rels/.rels",
                "xl/workbook.xml",
                "xl/_rels/workbook.xml.rels",
                "xl/worksheets/sheet1.xml",
                "xl/sharedStrings.xml",
                "xl/styles.xml",
            ]
        );
        assert!(xlsx_part(&parts, "xl/workbook.xml").contains("name=\"Sheet1\""));
    }

    #[test]
    fn xlsx_export_is_byte_deterministic() {
        let wb = xlsx_fixture_workbook();
        assert_eq!(to_xlsx(&wb), to_xlsx(&wb));
        assert_eq!(to_xlsx(&wb), to_xlsx(&xlsx_fixture_workbook()));
        assert_eq!(wb.to_xlsx(), to_xlsx(&wb));
    }

    // -----------------------------------------------------------------
    // XLSX import (Lane L-153): the emitter's mirror. Round-trip
    // over the full emit vocabulary, a foreign Python-zipfile
    // fixture, and the typed refusal / warning taxonomy.
    // -----------------------------------------------------------------

    /// A workbook over the emit vocabulary that round-trips
    /// exactly. It deliberately avoids the emitter's two documented
    /// losses that are indistinguishable in the package (a
    /// non-finite number, which emit writes as `#VALUE!`, and a
    /// formula cache of `Value::Empty`, which emit writes exactly
    /// like a `None` cache) and explicit `Cell::Empty` entries
    /// (emit omits them; absent and empty are the same cell).
    fn xlsx_round_trip_workbook() -> Workbook {
        let mut wb = Workbook::new();
        {
            let sh = wb.sheet_mut("Sheet1").unwrap();
            sh.cells.insert((0, 0), Cell::Number(42.0));
            sh.cells.insert((0, 1), Cell::Text("hello".to_string()));
            sh.cells.insert((0, 2), Cell::Text("hello".to_string())); // dedup
            sh.cells.insert((1, 0), Cell::Text(" padded ".to_string()));
            sh.cells.insert((1, 1), Cell::Text("a<b> & \"q\"".to_string()));
            sh.cells.insert((2, 0), Cell::Bool(true));
            sh.cells.insert((2, 1), Cell::Bool(false));
            sh.cells.insert((2, 2), Cell::Error(ERR_DIV0.to_string()));
            sh.cells.insert((2, 3), Cell::Number(-12.75));
            sh.cells.insert((3, 0), Cell::Number(0.5));
            sh.cells.insert((3, 1), Cell::Number(7.0));
            sh.set_format(0, 0, "#,##0"); // built-in id 3
            sh.set_format(1, 1, "0.000"); // custom numFmt, on a text cell
            sh.set_format(2, 3, "$#,##0.00"); // custom numFmt 164
            sh.set_format(3, 0, "0.00%"); // built-in id 10
            sh.set_format(3, 1, "General"); // built-in id 0
        }
        // Formulas through set_cell, so their caches are the
        // engine's own evaluation, exactly as in production use.
        wb.set_cell("Sheet1", 4, 0, Cell::formula("=A1*2")).unwrap(); // 84
        wb.set_cell("Sheet1", 4, 1, Cell::formula("=\"a\"&\"b\"")).unwrap(); // "ab"
        wb.set_cell("Sheet1", 4, 2, Cell::formula("=2>1")).unwrap(); // TRUE
        wb.set_cell("Sheet1", 4, 3, Cell::formula("=1/0")).unwrap(); // #DIV/0!
        {
            let sh = wb.sheet_mut("Sheet1").unwrap();
            // Never recalculated: cache stays None, inserted after
            // every set_cell so nothing recalcs it.
            sh.cells.insert((5, 0), Cell::formula("=SUM(A1:A1)"));
        }
        wb.add_sheet("Data & <Co>");
        wb.set_cell("Data & <Co>", 0, 0, Cell::Text("x".to_string())).unwrap();
        wb.set_cell("Data & <Co>", 0, 1, Cell::formula("=Sheet1!A1+1")).unwrap(); // 43
        wb.add_sheet("Empty Sheet");
        wb
    }

    #[test]
    fn xlsx_import_round_trip_full_vocabulary() {
        let wb = xlsx_round_trip_workbook();
        let imported = from_xlsx(&to_xlsx(&wb)).unwrap();
        // A pure emit package imports with NO warnings: nothing the
        // emitter writes is a named loss on the way back.
        assert_eq!(imported.warnings, Vec::<XlsxImportWarning>::new());
        // Workbook equality on every field emit carries: sheet
        // order and names, every cell (formulas with their caches
        // included), and every stored format.
        assert_eq!(imported.workbook, wb);
        assert_eq!(
            imported.workbook.sheets.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["Sheet1", "Data & <Co>", "Empty Sheet"]
        );
    }

    #[test]
    fn xlsx_import_foreign_python_fixture() {
        // A .xlsx built with Python zipfile (ZIP_STORED) whose XML
        // parts were authored by hand in Excel shape — NOT produced
        // by to_xlsx: inline strings, a rich-text shared string,
        // cells without r attributes, a row without r, a defined
        // name, a merge, a data validation. Fixture generated with
        // python3's zipfile module; see tests/fixtures/.
        let bytes = include_bytes!("../tests/fixtures/foreign.xlsx");
        let imported = from_xlsx(bytes).unwrap();
        let wb = &imported.workbook;
        assert_eq!(
            wb.sheets.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["Foreign", "Second"]
        );
        let sh = wb.sheet("Foreign").unwrap();
        // Inline string, rich-text shared string (runs concatenated),
        // plain number, custom-formatted number, whitespace-padded
        // shared string.
        assert_eq!(sh.get(0, 0), Some(&Cell::Text("inline hello".to_string())));
        assert_eq!(sh.get(0, 1), Some(&Cell::Text("rich text".to_string())));
        assert_eq!(sh.get(0, 2), Some(&Cell::Number(3.5)));
        assert_eq!(sh.get(0, 3), Some(&Cell::Number(2.5)));
        assert_eq!(sh.format_of(0, 3), Some("0.000"));
        assert_eq!(sh.get(0, 4), Some(&Cell::Text(" padded ".to_string())));
        // Row 2's cells carry no r: sequential columns A, B, C.
        assert_eq!(sh.get(1, 0), Some(&Cell::Bool(true)));
        assert_eq!(sh.get(1, 1), Some(&Cell::Number(7.0)));
        assert_eq!(sh.get(1, 2), Some(&Cell::Error(ERR_DIV0.to_string())));
        // The r-less row lands at row 3; its formula's cached value
        // (999) disagrees with the model's own evaluation (3.5 * 2)
        // and is preserved verbatim — NOT an import error, because
        // the model recomputes on recalculation, never at import.
        assert_eq!(
            sh.get(2, 0),
            Some(&Cell::Formula("=C1*2".to_string(), Some(Value::Number(999.0))))
        );
        // The merge anchor's shared string imported at A5.
        assert_eq!(sh.get(4, 0), Some(&Cell::Text("plain".to_string())));
        // Second sheet: no cells, but its styled empty cell's format
        // is held in the formats map.
        let second = wb.sheet("Second").unwrap();
        assert!(second.cells.is_empty());
        assert_eq!(second.format_of(0, 0), Some("0.000"));
        // Every model-external loss in the fixture is named exactly
        // once: the defined name, the merge, the data validation,
        // and the unconsumed core-properties part.
        assert_eq!(imported.warnings.len(), 4, "{:?}", imported.warnings);
        assert!(imported
            .warnings
            .contains(&XlsxImportWarning::DefinedName { name: "TaxRate".to_string() }));
        assert!(imported.warnings.contains(&XlsxImportWarning::MergedCells {
            sheet: "Foreign".to_string(),
            range: "A5:B5".to_string(),
        }));
        assert!(imported.warnings.contains(
            &XlsxImportWarning::IgnoredWorksheetElement {
                sheet: "Foreign".to_string(),
                element: "dataValidations".to_string(),
            }
        ));
        assert!(imported
            .warnings
            .contains(&XlsxImportWarning::IgnoredPart { part: "docProps/core.xml".to_string() }));
    }

    #[test]
    fn xlsx_import_deflated_excel_default_imports_like_stored_twin() {
        // Excel's default output is DEFLATE; since Lane L-155 the
        // DEFLATED foreign fixture imports to exactly the same
        // workbook and warnings as its STORED twin (the two
        // fixtures carry identical parts).
        let stored = from_xlsx(include_bytes!("../tests/fixtures/foreign.xlsx")).unwrap();
        let deflated =
            from_xlsx(include_bytes!("../tests/fixtures/foreign-deflated.xlsx")).unwrap();
        assert_eq!(deflated.workbook, stored.workbook);
        assert_eq!(deflated.warnings, stored.warnings);
    }

    #[test]
    fn xlsx_import_bzip2_package_is_typed_refusal() {
        // Method 12 (bzip2) is still not implemented: the refusal
        // is typed and names the entry.
        let bytes = include_bytes!("../tests/fixtures/foreign-bzip2.xlsx");
        match from_xlsx(bytes) {
            Err(XlsxImportError::Zip(il_zip::ZipError::UnsupportedCompression {
                entry,
                method,
            })) => {
                assert_eq!(entry, "[Content_Types].xml");
                assert_eq!(method, 12);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Build a package by hand (via the shared STORED writer) from
    /// `(name, xml)` parts.
    fn xlsx_package(parts: &[(&str, String)]) -> Vec<u8> {
        let entries: Vec<(&str, &[u8])> =
            parts.iter().map(|(n, x)| (*n, x.as_bytes())).collect();
        il_zip::zip_stored(&entries)
    }

    fn xlsx_minimal_workbook_xml(sheets: &str) -> String {
        format!(
            "{XLSX_XML_DECL}<workbook xmlns=\"{XLSX_MAIN_NS}\" xmlns:r=\"{XLSX_OFFICE_REL_NS}\"><sheets>{sheets}</sheets></workbook>"
        )
    }

    fn xlsx_rels_xml(rels: &str) -> String {
        format!("{XLSX_XML_DECL}<Relationships xmlns=\"{XLSX_PACKAGE_REL_NS}\">{rels}</Relationships>")
    }

    #[test]
    fn xlsx_import_missing_workbook_and_worksheet_part_refuse_typed() {
        // No xl/workbook.xml at all.
        let bytes = xlsx_package(&[("[Content_Types].xml", "<Types/>".to_string())]);
        assert!(matches!(from_xlsx(&bytes), Err(XlsxImportError::MissingWorkbookXml)));
        // A non-ZIP input fails at the ZIP layer, typed.
        assert!(matches!(
            from_xlsx(b"definitely not a zip"),
            Err(XlsxImportError::Zip(il_zip::ZipError::NotAZip))
        ));
        // workbook.xml lists Sheet1 -> worksheets/sheet9.xml, but
        // the package does not contain that part.
        let bytes = xlsx_package(&[
            (
                "xl/workbook.xml",
                xlsx_minimal_workbook_xml("<sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\"/>"),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                xlsx_rels_xml(
                    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet9.xml\"/>",
                ),
            ),
        ]);
        match from_xlsx(&bytes) {
            Err(XlsxImportError::MissingWorksheetPart { sheet, target }) => {
                assert_eq!(sheet, "Sheet1");
                assert_eq!(target, "xl/worksheets/sheet9.xml");
            }
            other => panic!("unexpected {other:?}"),
        }
        // An r:id with no relationship at all refuses the same way.
        let bytes = xlsx_package(&[(
            "xl/workbook.xml",
            xlsx_minimal_workbook_xml("<sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId7\"/>"),
        )]);
        match from_xlsx(&bytes) {
            Err(XlsxImportError::MissingWorksheetPart { sheet, target }) => {
                assert_eq!(sheet, "Sheet1");
                assert!(target.contains("rId7"), "{target}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn xlsx_import_unknown_style_warns_and_imports_unformatted() {
        // A1 uses s="7", past the end of cellXfs; B1 uses s="1",
        // whose xf carries numFmtId 14 — a built-in this importer
        // does not map (not one of the emitter's registry). Both
        // cells import with their values and NO format, each with
        // its named warning; C1's custom numFmt resolves normally.
        let sheet_xml = format!(
            "{XLSX_XML_DECL}<worksheet xmlns=\"{XLSX_MAIN_NS}\"><sheetData><row r=\"1\"><c r=\"A1\" s=\"7\"><v>1</v></c><c r=\"B1\" s=\"1\"><v>2</v></c><c r=\"C1\" s=\"2\"><v>3</v></c></row></sheetData></worksheet>"
        );
        let styles_xml = format!(
            "{XLSX_XML_DECL}<styleSheet xmlns=\"{XLSX_MAIN_NS}\"><numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"0.000\"/></numFmts><cellXfs count=\"3\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/><xf numFmtId=\"14\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/><xf numFmtId=\"164\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/></cellXfs></styleSheet>"
        );
        let bytes = xlsx_package(&[
            (
                "xl/workbook.xml",
                xlsx_minimal_workbook_xml("<sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\"/>"),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                xlsx_rels_xml(
                    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>",
                ),
            ),
            ("xl/worksheets/sheet1.xml", sheet_xml),
            ("xl/styles.xml", styles_xml),
        ]);
        let imported = from_xlsx(&bytes).unwrap();
        let sh = imported.workbook.sheet("Sheet1").unwrap();
        assert_eq!(sh.get(0, 0), Some(&Cell::Number(1.0)));
        assert_eq!(sh.get(0, 1), Some(&Cell::Number(2.0)));
        assert_eq!(sh.get(0, 2), Some(&Cell::Number(3.0)));
        assert_eq!(sh.format_of(0, 0), None);
        assert_eq!(sh.format_of(0, 1), None);
        assert_eq!(sh.format_of(0, 2), Some("0.000"));
        assert_eq!(imported.warnings.len(), 2, "{:?}", imported.warnings);
        assert!(imported.warnings.contains(&XlsxImportWarning::UnknownStyleIndex {
            sheet: "Sheet1".to_string(),
            index: 7,
        }));
        assert!(imported.warnings.contains(&XlsxImportWarning::UnmappedNumFmtId {
            xf_index: 1,
            num_fmt_id: 14,
        }));
    }

    #[test]
    fn xlsx_import_merge_with_non_anchor_value_refuses_typed() {
        // The foreign fixture pins the warning case (merge over
        // empty non-anchor cells). Here the merged range's
        // non-anchor cell C1 holds a value: importing would
        // silently drop it, so the whole import refuses typed.
        let sheet_xml = format!(
            "{XLSX_XML_DECL}<worksheet xmlns=\"{XLSX_MAIN_NS}\"><sheetData><row r=\"1\"><c r=\"B1\"><v>1</v></c><c r=\"C1\"><v>2</v></c></row></sheetData><mergeCells count=\"1\"><mergeCell ref=\"B1:C1\"/></mergeCells></worksheet>"
        );
        let bytes = xlsx_package(&[
            (
                "xl/workbook.xml",
                xlsx_minimal_workbook_xml("<sheet name=\"Sheet1\" sheetId=\"1\" r:id=\"rId1\"/>"),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                xlsx_rels_xml(
                    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>",
                ),
            ),
            ("xl/worksheets/sheet1.xml", sheet_xml),
        ]);
        match from_xlsx(&bytes) {
            Err(XlsxImportError::UnsupportedConstruct { construct }) => {
                assert!(construct.contains("B1:C1"), "{construct}");
                assert!(construct.contains("C1"), "{construct}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

}
