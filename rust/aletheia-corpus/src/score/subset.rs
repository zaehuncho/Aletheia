//! The C subset the scorer compiles from emitted C (WP8 round 6, review
//! finding 1): a positive rule in place of the round-5 blacklist.
//!
//! The source is read as the C translation phases read it, then checked
//! against an allow-list; anything the list does not name is refused with a
//! typed `c_invalid{construct:<kind>}` ([`Construct`]):
//!
//! 1. **Characters.** Every byte is printable ASCII, a space, a tab, or a
//!    line feed (a carriage return only right before a line feed): a form
//!    feed, a lone carriage return, or a non-ASCII byte could end a line or
//!    a comment for the compiler and not for this reader
//!    ([`Construct::Character`]). Any trigraph (`??=` and the other eight)
//!    is refused before anything else, as phase 1 would replace it
//!    ([`Construct::Trigraph`]).
//! 2. **Line splices.** Every backslash immediately followed by a line end
//!    is deleted (phase 2), so a keyword split across lines (`typ\` newline
//!    `edef`) is read as the keyword. Any other backslash is refused
//!    ([`Construct::Token`]).
//! 3. **Tokens** (phase 3): comments become white space; identifiers,
//!    preprocessing numbers (C's pp-number, so `1e+5` is one token), and
//!    punctuators by maximal munch. A string or character literal, or a
//!    number that is not a readable integer constant, is refused
//!    ([`Construct::Literal`]); a digraph (`<:` `:>` `<%` `%>` `%:` `%:%:`)
//!    is refused ([`Construct::Digraph`]); `#` and `##` are the
//!    preprocessor's; any punctuator outside `( ) { } ; , : ? = + - * / % &
//!    | ^ ~ ! < > <= >= == != << >> && || [ ]` is refused ([`Construct::Token`]).
//! 4. **Identifiers.** `typeof` and its spellings, inline assembly,
//!    `_Pragma`/`__pragma`, `__declspec`, and `typedef` are refused by
//!    name; any other C keyword outside `extern if else while do switch
//!    case default goto break continue return void` is [`Construct::Keyword`]
//!    (apart from the exact post-test sentinel below); any
//!    other identifier beginning with `_` (reserved to the implementation:
//!    MSVC keywords, predefined macros) is [`Construct::ReservedIdentifier`];
//!    any identifier in the harness runtime's `aletheia_rt_` namespace is
//!    [`Construct::RuntimeName`].
//! 5. **Structure** ([`parse`]): exactly one function definition at file
//!    scope, `<type> <name>(<parameters>) { ... }`, with the types `void`,
//!    `void *`, `uintN_t`, and `intN_t` (N in 8, 16, 32, 64). Result types
//!    also include `float` and `double` for the raw-bit return hooks. Block items
//!    are `extern` function prototypes, local declarations (with
//!    initializers), and the statements `if`/`else`, `while`, `do`,
//!    `switch`/`case`/`default`, labels, `goto`, `break`, `continue` inside
//!    a loop, `return`, blocks,
//!    and expression statements. A braced `do` loop can also use the exact
//!    expression `((void)(volatile unsigned char){0}, 1)` as its condition
//!    or after a comma-separated list of parenthesized update expressions.
//!    The exception recognizes only this expression in the post-test
//!    grammar. Every extern declaration is read here,
//!    from the tokens, wherever it stands. A parenthesized declarator or an
//!    abstract declarator with a parameter list is
//!    [`Construct::FunctionPointer`]; a block-scope prototype without
//!    `extern` or an extern object is [`Construct::Extern`]; a name that
//!    is already visible is [`Construct::Redeclared`] (an identical extern
//!    prototype excepted); an identifier that names nothing declared, or a
//!    `goto` to no label, is [`Construct::Undeclared`]; unary `*` and `&`
//!    (memory other than through the hooks) are [`Construct::RawMemory`];
//!    a function name used other than as a callee is
//!    [`Construct::FunctionValue`]; a call whose callee is not a plain
//!    identifier is [`Construct::CallThroughValue`]; anything else the
//!    grammar does not hold is [`Construct::Syntax`].
//!    Vector scratch storage is a zero-initialized local `uint32_t[4]`
//!    or `uint32_t[8]` declared before the first statement. Only constant
//!    in-bounds indices and exact vector hooks may use it.
//! 6. **Calls** ([`check`]): every extern declaration must name a hook of a
//!    known family ([`super::contract::Family`]), else [`Construct::Extern`];
//!    and every call's callee must be such a declared hook or the
//!    function's own definition name, else [`Construct::Callee`].

use std::collections::{BTreeMap, BTreeSet};

use super::contract::{
    Family, Prototype, ScalarFloatHook, f16_narrow_store, family, float_buffer_arguments,
    float_mask_predicates, prototype, scalar_float_hook, vector_hook_lanes,
};

/// A C construct the scorer never compiles from emitted C
/// (`c_invalid{construct:<kind>}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Construct {
    /// A byte outside printable ASCII, space, tab, and line ends.
    Character,
    /// `??=` and the other trigraphs.
    Trigraph,
    /// `<:`, `:>`, `<%`, `%>`, `%:`, `%:%:`.
    Digraph,
    /// A string or character literal, or a number that is not a readable
    /// integer constant.
    Literal,
    /// A punctuator or character outside the subset.
    Token,
    /// `#include`.
    Include,
    /// `#define`.
    Define,
    /// Any other preprocessor directive, `##`, `_Pragma`, or `__pragma`.
    Preprocessor,
    /// `__asm`, `_asm`, `asm`, `__asm__`.
    InlineAsm,
    /// `__declspec`.
    Declspec,
    /// `typedef`.
    Typedef,
    /// `typeof`, `__typeof__`, `__typeof`, `typeof_unqual`,
    /// `__typeof_unqual__`.
    Typeof,
    /// Any other C keyword outside the subset.
    Keyword,
    /// Any other identifier beginning with `_`.
    ReservedIdentifier,
    /// An identifier in the harness runtime's `aletheia_rt_` namespace.
    RuntimeName,
    /// A function pointer declarator or abstract declarator.
    FunctionPointer,
    /// A call whose callee is not a plain identifier.
    CallThroughValue,
    /// A call whose callee is neither a declared hook nor the function's
    /// own name.
    Callee,
    /// A function name used as a value.
    FunctionValue,
    /// An identifier that names nothing declared, or a `goto` to no label.
    Undeclared,
    /// A declaration of a name that is already visible.
    Redeclared,
    /// An extern declaration that is not a hook of a known family, an
    /// extern object, or a block-scope prototype without `extern`.
    Extern,
    /// Unary `*` or `&`.
    RawMemory,
    /// File scope holds something other than the one definition.
    FileScope,
    /// Anything else the subset's grammar does not hold.
    Syntax,
    /// An assignment whose target is not a declared parameter or local by
    /// its plain name (round 7).
    Lvalue,
    /// A name that is a macro of the translation unit (round 7,
    /// [`macro_issue`]).
    MacroName,
    /// `cl /E` gives other tokens than the source (round 7,
    /// `recompile::Compiler::preprocessed_issue`).
    Preprocessed,
    /// A declared name (function, parameter, local, hook, or a hook's
    /// parameter) that is one of the prelude's type names (round 8): it
    /// would shadow the typedef, so `(uint8_t) - x` is a cast to the
    /// subset and a subtraction to `cl`.
    TypeName,
}

impl Construct {
    /// The typed `c_invalid` check (`construct:<kind>`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Character => "construct:character",
            Self::Trigraph => "construct:trigraph",
            Self::Digraph => "construct:digraph",
            Self::Literal => "construct:literal",
            Self::Token => "construct:token",
            Self::Include => "construct:include",
            Self::Define => "construct:define",
            Self::Preprocessor => "construct:preprocessor",
            Self::InlineAsm => "construct:inline_asm",
            Self::Declspec => "construct:declspec",
            Self::Typedef => "construct:typedef",
            Self::Typeof => "construct:typeof",
            Self::Keyword => "construct:keyword",
            Self::ReservedIdentifier => "construct:reserved_identifier",
            Self::RuntimeName => "construct:runtime_name",
            Self::FunctionPointer => "construct:function_pointer",
            Self::CallThroughValue => "construct:call_through_value",
            Self::Callee => "construct:callee",
            Self::FunctionValue => "construct:function_value",
            Self::Undeclared => "construct:undeclared",
            Self::Redeclared => "construct:redeclared",
            Self::Extern => "construct:extern",
            Self::RawMemory => "construct:raw_memory",
            Self::FileScope => "construct:file_scope",
            Self::Syntax => "construct:syntax",
            Self::Lvalue => "construct:lvalue",
            Self::MacroName => "construct:macro_name",
            Self::Preprocessed => "construct:preprocessed",
            Self::TypeName => "construct:type_name",
        }
    }
}

/// A refusal: the construct and a detail.
pub type Issue = (Construct, String);

/// One token after translation phases 1 to 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Identifier(String),
    /// A preprocessing number: its value as an integer constant (with
    /// `U`/`L` suffixes), or `None` when it is not one.
    Number(Option<u64>),
    Punct(&'static str),
    /// Text the lexer refuses outright (a character, a trigraph, a
    /// literal, an unterminated comment, a stray backslash).
    Refused(Construct, String),
}

/// Punctuators, longest first (maximal munch).
const PUNCTUATORS: &[&str] = &[
    "%:%:", "...", "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "*=", "/=", "%=", "+=", "-=", "&=", "^=", "|=", "##", "<:", ":>", "<%", "%>", "%:", "[", "]",
    "(", ")", "{", "}", ".", "&", "*", "+", "-", "~", "!", "/", "%", "<", ">", "^", "|", "?", ":",
    ";", "=", ",", "#",
];

/// The punctuators of the subset.
const ALLOWED_PUNCTUATORS: &[&str] = &[
    "(", ")", "{", "}", ";", ",", ":", "?", "=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!",
    "<", ">", "<=", ">=", "==", "!=", "<<", ">>", "&&", "||", "[", "]",
];

const DIGRAPHS: &[&str] = &["<:", ":>", "<%", "%>", "%:", "%:%:"];

/// The keywords of the subset.
const ALLOWED_KEYWORDS: &[&str] = &[
    "extern", "if", "else", "while", "do", "switch", "case", "default", "goto", "break",
    "continue", "return", "void", "float", "double",
];

/// C17 and C23 keywords (and MSVC's keywords without a leading underscore).
const KEYWORDS: &[&str] = &[
    "alignas",
    "alignof",
    "auto",
    "bool",
    "break",
    "case",
    "char",
    "const",
    "constexpr",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "false",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "nullptr",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "struct",
    "switch",
    "thread_local",
    "true",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
];

/// The integer types of the subset (`<stdint.h>`, which the harness adds).
const INTEGER_TYPES: &[&str] = &[
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
];

fn is_type_word(word: &str) -> bool {
    word == "void" || INTEGER_TYPES.contains(&word)
}

/// The harness runtime's namespace (`aletheia_rt_image_base` and the rest).
pub const RUNTIME_PREFIX: &str = "aletheia_rt_";

/// The tokens of `source` after translation phases 1 to 3 (see the module
/// documentation). Never fails: text it refuses is a [`Token::Refused`]
/// token in its place, and lexing goes on after it.
pub fn lex(source: &str) -> Vec<Token> {
    lex_with_numbers(source, |_, _| {})
}

// The public token stream stores integer values. The parser additionally
// needs the exact spellings of the two sentinel literals.
fn lex_with_numbers(source: &str, mut observe_number: impl FnMut(usize, &str)) -> Vec<Token> {
    let mut tokens = Vec::new();
    let raw = source.as_bytes();
    // Phase 0: the characters.
    for (at, &byte) in raw.iter().enumerate() {
        let fine = matches!(byte, 0x20..=0x7e | b'\t' | b'\n')
            || (byte == b'\r' && raw.get(at + 1) == Some(&b'\n'));
        if !fine {
            tokens.push(Token::Refused(
                Construct::Character,
                format!("byte {byte:#04x} at offset {at}"),
            ));
        }
    }
    // Phase 1: trigraphs.
    for at in 0..raw.len().saturating_sub(2) {
        if raw[at] == b'?' && raw[at + 1] == b'?' && b"=(/)'<!>-".contains(&raw[at + 2]) {
            tokens.push(Token::Refused(
                Construct::Trigraph,
                format!("??{} at offset {at}", raw[at + 2] as char),
            ));
        }
    }
    // Phase 2: line splices.
    let spliced = source.replace("\\\r\n", "").replace("\\\n", "");
    let text = spliced.as_str();
    let bytes = text.as_bytes();
    // Phase 3: tokens.
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let rest = &text[at..];
        if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
            at += 1;
        } else if let Some(comment) = rest.strip_prefix("/*") {
            match comment.find("*/") {
                Some(end) => at += 2 + end + 2,
                None => {
                    tokens.push(Token::Refused(
                        Construct::Syntax,
                        "an unterminated comment".to_owned(),
                    ));
                    at = bytes.len();
                }
            }
        } else if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if byte == b'"' || byte == b'\'' {
            let start = at;
            at += 1;
            while at < bytes.len() && bytes[at] != byte && bytes[at] != b'\n' {
                at += if bytes[at] == b'\\' { 2 } else { 1 };
            }
            at = (at + 1).min(bytes.len());
            tokens.push(Token::Refused(
                Construct::Literal,
                format!("the literal {}", &text[start..at.min(text.len())]),
            ));
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = at;
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                at += 1;
            }
            tokens.push(Token::Identifier(text[start..at].to_owned()));
        } else if byte.is_ascii_digit()
            || (byte == b'.' && bytes.get(at + 1).is_some_and(u8::is_ascii_digit))
        {
            let start = at;
            at += 1;
            while at < bytes.len() {
                let next = bytes[at];
                if matches!(next, b'e' | b'E' | b'p' | b'P')
                    && matches!(bytes.get(at + 1), Some(b'+' | b'-'))
                {
                    at += 2;
                } else if next.is_ascii_alphanumeric() || next == b'_' || next == b'.' {
                    at += 1;
                } else {
                    break;
                }
            }
            let spelling = &text[start..at];
            observe_number(tokens.len(), spelling);
            tokens.push(Token::Number(integer_value(spelling)));
        } else if let Some(punct) = PUNCTUATORS.iter().find(|punct| rest.starts_with(**punct)) {
            tokens.push(Token::Punct(punct));
            at += punct.len();
        } else {
            let character = rest.chars().next().unwrap_or('?');
            tokens.push(Token::Refused(
                Construct::Token,
                format!("the character {character:?}"),
            ));
            at += character.len_utf8();
        }
    }
    tokens
}

/// The value of an integer constant: hexadecimal, octal (a leading `0`),
/// or decimal digits, then any `U`/`L` suffix letters; `None` otherwise
/// (a float, an exponent, an MSVC `i64` suffix, a value past 64 bits).
fn integer_value(text: &str) -> Option<u64> {
    let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
    match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            u64::from_str_radix(hex, 16).ok()
        }
        Some(_) => None,
        None if digits.len() > 1 && digits.starts_with('0') => {
            u64::from_str_radix(&digits[1..], 8).ok()
        }
        None if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            digits.parse::<u64>().ok()
        }
        None => None,
    }
}

// The compiler's exact progress expression stays visible to macro checks.
const PROGRESS_EXPRESSION_TOKENS: usize = 15;

#[derive(Default)]
struct ProgressConditions {
    expressions: Vec<usize>,
    by_condition: BTreeMap<usize, usize>,
}

fn progress_conditions(tokens: &[Token], plain_decimal: &[usize]) -> ProgressConditions {
    use Token::{Identifier, Number, Punct};
    let mut result = ProgressConditions::default();
    let mut parentheses = Vec::new();
    let after_while = |open: usize| {
        open.checked_sub(1)
            .is_some_and(|at| matches!(&tokens[at], Identifier(word) if word == "while"))
    };
    for (at, token) in tokens.iter().enumerate() {
        if matches!(token, Punct(")")) {
            parentheses.pop();
        }
        if !matches!(token, Punct("(")) {
            continue;
        }
        let end = at + PROGRESS_EXPRESSION_TOKENS;
        let exact = matches!(
            tokens.get(at..end),
            Some([
                Punct("("), Punct("("), Identifier(void_word), Punct(")"),
                Punct("("), Identifier(volatile), Identifier(unsigned), Identifier(char_word),
                Punct(")"), Punct("{"), Number(Some(0)), Punct("}"), Punct(","),
                Number(Some(1)), Punct(")"),
            ]) if void_word == "void" && volatile == "volatile"
                && unsigned == "unsigned" && char_word == "char"
        ) && plain_decimal.binary_search(&(at + 10)).is_ok()
            && plain_decimal.binary_search(&(at + 13)).is_ok();
        if exact {
            let condition = match (parentheses.as_slice(), tokens.get(end..)) {
                ([.., outer], Some([Punct(")"), Punct(";"), ..]))
                    if *outer + 1 == at && after_while(*outer) =>
                {
                    Some(*outer)
                }
                ([.., outer, grouped], Some([Punct(")"), Punct(")"), Punct(";"), ..]))
                    if *outer + 1 == *grouped && *grouped + 1 < at && after_while(*outer) =>
                {
                    Some(*outer)
                }
                _ => None,
            };
            if let Some(open) = condition {
                result.expressions.push(at);
                result.by_condition.insert(open, at);
            }
        }
        parentheses.push(at);
    }
    result
}

fn inside_progress_condition(index: usize, starts: &[usize]) -> bool {
    let end = starts.partition_point(|&start| start <= index);
    // Only the three type words need a token-policy exception.
    end > 0 && (5..=7).contains(&(index - starts[end - 1]))
}

/// The token-level refusals (steps 1 to 4 of the module documentation), in
/// source order: the first one, or `None`.
pub fn token_issue(tokens: &[Token]) -> Option<Issue> {
    token_issue_with_progress(tokens, &[])
}

fn token_issue_with_progress(tokens: &[Token], progress: &[usize]) -> Option<Issue> {
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Refused(kind, detail) => return Some((*kind, detail.clone())),
            Token::Punct(punct @ ("#" | "##")) => {
                let directive = match tokens.get(index + 1) {
                    Some(Token::Identifier(name)) if *punct == "#" => name.as_str(),
                    _ => "",
                };
                let kind = match directive {
                    "include" => Construct::Include,
                    "define" => Construct::Define,
                    _ => Construct::Preprocessor,
                };
                return Some((kind, format!("{punct}{directive}")));
            }
            Token::Punct(punct) if DIGRAPHS.contains(punct) => {
                return Some((Construct::Digraph, (*punct).to_owned()));
            }
            Token::Punct(punct) if !ALLOWED_PUNCTUATORS.contains(punct) => {
                return Some((Construct::Token, format!("the punctuator {punct}")));
            }
            Token::Number(None) => {
                return Some((
                    Construct::Literal,
                    "a number that is not a readable integer constant".to_owned(),
                ));
            }
            Token::Identifier(name) => {
                if let Some(kind) = identifier_issue(name)
                    && !(kind == Construct::Keyword && inside_progress_condition(index, progress))
                {
                    return Some((kind, name.clone()));
                }
            }
            _ => {}
        }
    }
    None
}

/// The refusal of one identifier by name (step 4), or `None`.
fn identifier_issue(name: &str) -> Option<Construct> {
    let kind = match name {
        "asm" | "_asm" | "__asm" | "__asm__" => Construct::InlineAsm,
        "_Pragma" | "__pragma" => Construct::Preprocessor,
        "__declspec" => Construct::Declspec,
        "typedef" => Construct::Typedef,
        "typeof" | "__typeof__" | "__typeof" | "typeof_unqual" | "__typeof_unqual__" => {
            Construct::Typeof
        }
        _ if name.starts_with(RUNTIME_PREFIX) => Construct::RuntimeName,
        _ if name.starts_with('_') => Construct::ReservedIdentifier,
        _ if KEYWORDS.contains(&name) && !ALLOWED_KEYWORDS.contains(&name) => Construct::Keyword,
        _ => return None,
    };
    Some(kind)
}

/// The first identifier of `source` (as the translation phases read it:
/// labels, parameters, locals, hooks, types, keywords alike) that is a
/// macro of its translation unit, `macros` (round 7: the names
/// `recompile::Compiler::macro_names` reads from the exact prelude and
/// flags), as [`Construct::MacroName`]; or `None`. The preprocessor would
/// replace such a name before the compiler sees it, so the subset's reading
/// of the source would not be the compiler's.
pub fn macro_issue(source: &str, macros: &BTreeSet<String>) -> Option<Issue> {
    lex(source).into_iter().find_map(|token| match token {
        Token::Identifier(name) if macros.contains(&name) => Some((
            Construct::MacroName,
            format!("{name} is a macro of the translation unit"),
        )),
        _ => None,
    })
}

/// What a name in scope denotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    Parameter,
    FloatParameter(String),
    Local,
    /// A zero-initialized vector scratch array with four or eight lanes.
    VectorLocal(u64),
    /// A function declared `extern` (a hook).
    Extern(Prototype),
    /// The function's own definition.
    Own,
}

/// What [`parse`] reads from a source in the subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub definition: Prototype,
    /// Every extern declaration, in source order, once per name.
    pub externs: Vec<Prototype>,
    /// Every call: the callee's name and what it denotes, in source order.
    pub calls: Vec<(String, Name)>,
}

/// Steps 1 to 5 of the module documentation: the tokens, then the one
/// definition with every extern declaration and call read from them.
pub fn parse(source: &str) -> Result<Parsed, Issue> {
    let mut plain_decimal = Vec::new();
    let tokens = lex_with_numbers(source, |index, spelling| {
        if matches!(spelling, "0" | "1") {
            plain_decimal.push(index);
        }
    });
    let progress = progress_conditions(&tokens, &plain_decimal);
    if let Some(issue) = token_issue_with_progress(&tokens, &progress.expressions) {
        return Err(issue);
    }
    let mut parser = Parser {
        tokens: &tokens,
        progress: &progress.by_condition,
        at: 0,
        in_loop: false,
        started_body: false,
        scopes: Vec::new(),
        labels: BTreeSet::new(),
        gotos: Vec::new(),
        externs: Vec::new(),
        calls: Vec::new(),
        declared: BTreeMap::new(),
    };
    let definition = parser.definition()?;
    if let Some(target) = parser
        .gotos
        .iter()
        .find(|target| !parser.labels.contains(*target))
    {
        return Err((
            Construct::Undeclared,
            format!("goto {target} names no label"),
        ));
    }
    Ok(Parsed {
        definition,
        externs: parser.externs,
        calls: parser.calls,
    })
}

/// The whole check (steps 1 to 6): [`parse`], then every extern must be a
/// hook of a known family and every callee a declared hook or the
/// function's own name.
pub fn check(source: &str) -> Result<Parsed, Issue> {
    let parsed = parse(source)?;
    if let Some(unknown) = parsed
        .externs
        .iter()
        .find(|hook| family(&hook.name).0 == Family::Unknown)
    {
        return Err((
            Construct::Extern,
            format!("{} is not a hook of a known family", unknown.name),
        ));
    }
    if let Some((name, _)) = parsed
        .calls
        .iter()
        .find(|(_, name)| !matches!(name, Name::Own | Name::Extern(_)))
    {
        return Err((
            Construct::Callee,
            format!("{name} is neither a declared hook nor the function's own name"),
        ));
    }
    Ok(parsed)
}

struct Parser<'t> {
    tokens: &'t [Token],
    progress: &'t BTreeMap<usize, usize>,
    at: usize,
    in_loop: bool,
    started_body: bool,
    scopes: Vec<BTreeMap<String, Name>>,
    labels: BTreeSet<String>,
    gotos: Vec<String>,
    externs: Vec<Prototype>,
    calls: Vec<(String, Name)>,
    /// The first meaning of every name declared anywhere in the function.
    declared: BTreeMap<String, Name>,
}

fn syntax(detail: impl Into<String>) -> Issue {
    (Construct::Syntax, detail.into())
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.at + offset)
    }

    fn is_punct(&self, punct: &str) -> bool {
        matches!(self.peek(), Some(Token::Punct(found)) if *found == punct)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Token::Identifier(found)) if found == word)
    }

    fn eat_punct(&mut self, punct: &str) -> bool {
        let found = self.is_punct(punct);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect_punct(&mut self, punct: &str) -> Result<(), Issue> {
        if self.eat_punct(punct) {
            Ok(())
        } else {
            Err(syntax(format!("expected {punct} at token {}", self.at)))
        }
    }

    fn identifier(&mut self) -> Result<String, Issue> {
        match self.peek() {
            Some(Token::Identifier(name)) => {
                let name = name.clone();
                self.at += 1;
                Ok(name)
            }
            _ => Err(syntax(format!("expected a name at token {}", self.at))),
        }
    }

    fn integer(&mut self) -> Result<u64, Issue> {
        let Some(Token::Number(Some(value))) = self.peek() else {
            return Err(syntax(format!(
                "expected an integer constant at token {}",
                self.at
            )));
        };
        let value = *value;
        self.at += 1;
        Ok(value)
    }

    /// Whether the next token begins a type.
    fn at_type(&self) -> bool {
        matches!(self.peek(), Some(Token::Identifier(word)) if is_type_word(word))
    }

    /// `void`, `void *`, or an integer type.
    fn type_name(&mut self) -> Result<String, Issue> {
        let word = self.identifier()?;
        if !is_type_word(&word) {
            return Err(syntax(format!("{word} is not a type of the subset")));
        }
        if self.eat_punct("*") {
            if word != "void" {
                return Err(syntax(format!("the pointer type {word} *")));
            }
            if self.is_punct("*") {
                return Err(syntax("a pointer to a pointer"));
            }
            return Ok("void *".to_owned());
        }
        Ok(word)
    }

    fn abi_type(&mut self) -> Result<String, Issue> {
        if self.is_word("float") || self.is_word("double") {
            self.identifier()
        } else {
            self.type_name()
        }
    }

    /// A type followed by a declarator: refuses a parenthesized declarator.
    fn declarator_name(&mut self) -> Result<String, Issue> {
        if self.is_punct("(") {
            return Err((
                Construct::FunctionPointer,
                format!("a parenthesized declarator at token {}", self.at),
            ));
        }
        self.declared_name()
    }

    /// A name being declared: never one of the prelude's type names
    /// (round 8, [`Construct::TypeName`]).
    fn declared_name(&mut self) -> Result<String, Issue> {
        let name = self.identifier()?;
        if is_type_word(&name) {
            return Err((
                Construct::TypeName,
                format!("the type name {name} declared as a name"),
            ));
        }
        if ALLOWED_KEYWORDS.contains(&name.as_str()) {
            return Err(syntax(format!("the keyword {name} declared as a name")));
        }
        Ok(name)
    }

    fn lookup(&self, name: &str) -> Option<&Name> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn declare(&mut self, name: &str, what: Name) -> Result<(), Issue> {
        // One meaning per name in the whole function (round 7, review Low):
        // an extern declared again anywhere (a sibling block too) with
        // another prototype, or a name that is a local in one block and a
        // hook in another, is refused.
        if let Some(first) = self.declared.get(name)
            && *first != what
        {
            return Err((
                Construct::Redeclared,
                format!("{name} is declared again with another meaning"),
            ));
        }
        self.declared
            .entry(name.to_owned())
            .or_insert_with(|| what.clone());
        if let Some(found) = self.lookup(name) {
            if let (Name::Extern(old), Name::Extern(new)) = (found, &what)
                && old == new
            {
                return Ok(());
            }
            return Err((
                Construct::Redeclared,
                format!("{name} is declared while another {name} is visible"),
            ));
        }
        if let Name::Extern(prototype) = &what
            && !self
                .externs
                .iter()
                .any(|known| known.name == prototype.name)
        {
            self.externs.push(prototype.clone());
        }
        self.scopes
            .last_mut()
            .expect("a scope is open")
            .insert(name.to_owned(), what);
        Ok(())
    }

    /// The one definition, then the end of the source.
    fn definition(&mut self) -> Result<Prototype, Issue> {
        if !self.at_type() && !self.is_word("float") && !self.is_word("double") {
            return Err((
                Construct::FileScope,
                "the source does not begin with the definition".to_owned(),
            ));
        }
        let result = self.abi_type()?;
        let name = self.declarator_name()?;
        self.expect_punct("(")?;
        let mut parameters = Vec::new();
        let mut names = Vec::new();
        if self.is_word("void") && matches!(self.peek_at(1), Some(Token::Punct(")"))) {
            self.at += 1;
        } else {
            loop {
                let ty = self.abi_type()?;
                if ty == "void" {
                    return Err(syntax("a void parameter"));
                }
                names.push(self.declarator_name()?);
                parameters.push(ty);
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        self.expect_punct(")")?;
        if !self.is_punct("{") {
            return Err((
                Construct::FileScope,
                "file scope holds a declaration, not the definition".to_owned(),
            ));
        }
        let definition = Prototype {
            result,
            name: name.clone(),
            parameters,
        };
        self.scopes.push(BTreeMap::from([(name, Name::Own)]));
        self.scopes.push(BTreeMap::new());
        for (name, ty) in names.into_iter().zip(&definition.parameters) {
            let parameter = if matches!(ty.as_str(), "float" | "double") {
                Name::FloatParameter(ty.clone())
            } else {
                Name::Parameter
            };
            self.declare(&name, parameter)?;
        }
        self.at += 1;
        self.block_items()?;
        self.scopes.clear();
        if self.at != self.tokens.len() {
            return Err((
                Construct::FileScope,
                format!(
                    "file scope holds more after the definition at token {}",
                    self.at
                ),
            ));
        }
        Ok(definition)
    }

    /// Block items up to and including the closing `}`, in the open scope.
    fn block_items(&mut self) -> Result<(), Issue> {
        loop {
            if self.eat_punct("}") {
                return Ok(());
            }
            if self.peek().is_none() {
                return Err(syntax("an unterminated block"));
            }
            self.block_item()?;
        }
    }

    fn block_item(&mut self) -> Result<(), Issue> {
        if self.is_word("extern") {
            self.at += 1;
            return self.extern_declaration();
        }
        if self.at_type() {
            return self.local_declaration();
        }
        self.started_body = true;
        self.statement()
    }

    /// `extern <type> <name>(<types and optional names>);`
    fn extern_declaration(&mut self) -> Result<(), Issue> {
        let result = self.abi_type()?;
        let name = self.declarator_name()?;
        if !self.is_punct("(") {
            return Err((Construct::Extern, format!("the extern object {name}")));
        }
        self.at += 1;
        let mut text = format!("{result} {name}(");
        if self.is_word("void") && matches!(self.peek_at(1), Some(Token::Punct(")"))) {
            self.at += 1;
            text.push_str("void");
        } else {
            let mut first = true;
            loop {
                let ty = self.abi_type()?;
                if ty == "void" {
                    return Err(syntax("a void parameter"));
                }
                if !first {
                    text.push_str(", ");
                }
                first = false;
                text.push_str(&ty);
                if self.is_punct("(") {
                    return Err((
                        Construct::FunctionPointer,
                        format!("a function parameter declarator at token {}", self.at),
                    ));
                }
                if let Some(Token::Identifier(_)) = self.peek() {
                    let parameter = self.declared_name()?;
                    text.push(' ');
                    text.push_str(&parameter);
                }
                if !self.eat_punct(",") {
                    break;
                }
            }
        }
        self.expect_punct(")")?;
        self.expect_punct(";")?;
        text.push(')');
        let declared =
            prototype(&text).ok_or_else(|| syntax(format!("an unreadable extern {text}")))?;
        self.declare(&name, Name::Extern(declared))
    }

    /// `<type> <name> [= <expression>] {, <name> [= <expression>]};`
    fn local_declaration(&mut self) -> Result<(), Issue> {
        let ty = self.type_name()?;
        if ty == "void" {
            return Err(syntax("a void object"));
        }
        loop {
            let name = self.declarator_name()?;
            if self.is_punct("(") {
                return Err((
                    Construct::Extern,
                    format!("the block-scope function declaration {name} without extern"),
                ));
            }
            if self.eat_punct("[") {
                let lanes = self.integer()?;
                if ty != "uint32_t"
                    || self.scopes.len() != 2
                    || self.started_body
                    || !matches!(lanes, 4 | 8)
                {
                    return Err((Construct::RawMemory, format!("unapproved array {name}")));
                }
                self.expect_punct("]")?;
                self.expect_punct("=")?;
                self.expect_punct("{")?;
                if self.integer()? != 0 {
                    return Err(syntax(format!("vector array {name} must start at zero")));
                }
                self.expect_punct("}")?;
                self.declare(&name, Name::VectorLocal(lanes))?;
                if !self.eat_punct(",") {
                    break;
                }
                continue;
            }
            if self.eat_punct("=") {
                self.assignment()?;
            }
            // The name is visible from the end of its declarator on.
            self.declare(&name, Name::Local)?;
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(";")
    }

    fn statement(&mut self) -> Result<(), Issue> {
        let word = match self.peek() {
            Some(Token::Identifier(word)) => Some(word.clone()),
            _ => None,
        };
        match word.as_deref() {
            Some("if") => {
                self.at += 1;
                self.condition()?;
                self.statement()?;
                if self.is_word("else") {
                    self.at += 1;
                    self.statement()?;
                }
                Ok(())
            }
            Some("while") => {
                self.at += 1;
                self.condition()?;
                self.loop_body()
            }
            Some("switch") => {
                self.at += 1;
                self.condition()?;
                self.statement()
            }
            Some("do") => {
                self.at += 1;
                let braced_body = self.is_punct("{");
                self.loop_body()?;
                if !self.is_word("while") {
                    return Err(syntax("a do without while"));
                }
                self.at += 1;
                // A compound body closes before this while. An unbraced
                // label can end a statement in this parser even when C
                // still treats the following while as its labeled body.
                if braced_body && let Some(&marker) = self.progress.get(&self.at) {
                    self.progress_condition(marker)?;
                } else {
                    self.condition()?;
                }
                self.expect_punct(";")
            }
            Some("case") => {
                self.at += 1;
                self.conditional()?;
                self.expect_punct(":")
            }
            Some("default") => {
                self.at += 1;
                self.expect_punct(":")
            }
            Some("goto") => {
                self.at += 1;
                let label = self.identifier()?;
                self.gotos.push(label);
                self.expect_punct(";")
            }
            Some("break") => {
                self.at += 1;
                self.expect_punct(";")
            }
            Some("continue") => {
                if !self.in_loop {
                    return Err(syntax("continue outside a loop"));
                }
                self.at += 1;
                self.expect_punct(";")
            }
            Some("return") => {
                self.at += 1;
                if !self.eat_punct(";") {
                    self.expression()?;
                    self.expect_punct(";")?;
                }
                Ok(())
            }
            Some("else") | Some("extern") | Some("void") => {
                Err(syntax(format!("a misplaced {}", word.unwrap_or_default())))
            }
            Some(label) if matches!(self.peek_at(1), Some(Token::Punct(":"))) => {
                if !self.labels.insert(label.to_owned()) {
                    return Err((Construct::Redeclared, format!("the label {label}")));
                }
                self.at += 2;
                Ok(())
            }
            _ if self.is_punct("{") => {
                self.at += 1;
                self.scopes.push(BTreeMap::new());
                self.block_items()?;
                self.scopes.pop();
                Ok(())
            }
            _ if self.eat_punct(";") => Ok(()),
            _ => {
                self.expression()?;
                self.expect_punct(";")
            }
        }
    }

    fn loop_body(&mut self) -> Result<(), Issue> {
        let parent = std::mem::replace(&mut self.in_loop, true);
        let result = self.statement();
        self.in_loop = parent;
        result
    }

    fn progress_condition(&mut self, marker: usize) -> Result<(), Issue> {
        self.expect_punct("(")?;
        let updates = self.at != marker;
        if updates {
            self.expect_punct("(")?;
            while self.at < marker {
                self.expect_punct("(")?;
                self.expression()?;
                self.expect_punct(")")?;
                self.expect_punct(",")?;
            }
            if self.at != marker {
                return Err(syntax("invalid post-test update expression"));
            }
        }
        self.at += PROGRESS_EXPRESSION_TOKENS;
        if updates {
            self.expect_punct(")")?;
        }
        self.expect_punct(")")
    }

    /// `( <expression> )` of a statement.
    fn condition(&mut self) -> Result<(), Issue> {
        self.expect_punct("(")?;
        self.expression()?;
        self.expect_punct(")")
    }

    fn expression(&mut self) -> Result<(), Issue> {
        self.assignment()?;
        while self.eat_punct(",") {
            self.assignment()?;
        }
        Ok(())
    }

    fn assignment(&mut self) -> Result<(), Issue> {
        let start = self.at;
        self.conditional()?;
        if self.is_punct("=") {
            // An lvalue is a name or one checked lane of a vector local.
            let writable = match &self.tokens[start..self.at] {
                [Token::Identifier(name)] => {
                    matches!(self.lookup(name), Some(Name::Parameter | Name::Local))
                }
                [
                    Token::Identifier(name),
                    Token::Punct("["),
                    Token::Number(Some(index)),
                    Token::Punct("]"),
                ] => {
                    matches!(self.lookup(name), Some(Name::VectorLocal(lanes)) if index < lanes)
                }
                _ => false,
            };
            if !writable {
                return Err((
                    Construct::Lvalue,
                    format!("an assignment to a non-name at token {start}"),
                ));
            }
            self.at += 1;
            self.assignment()?;
        }
        Ok(())
    }

    fn conditional(&mut self) -> Result<(), Issue> {
        self.binary(0)?;
        if self.eat_punct("?") {
            self.expression()?;
            self.expect_punct(":")?;
            self.conditional()?;
        }
        Ok(())
    }

    /// Binary operators by C precedence, from `||` (0) to `*` (9).
    fn binary(&mut self, level: usize) -> Result<(), Issue> {
        const LEVELS: &[&[&str]] = &[
            &["||"],
            &["&&"],
            &["|"],
            &["^"],
            &["&"],
            &["==", "!="],
            &["<", ">", "<=", ">="],
            &["<<", ">>"],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        let Some(operators) = LEVELS.get(level) else {
            return self.unary();
        };
        self.binary(level + 1)?;
        while matches!(self.peek(), Some(Token::Punct(found)) if operators.contains(found)) {
            self.at += 1;
            self.binary(level + 1)?;
        }
        Ok(())
    }

    fn unary(&mut self) -> Result<(), Issue> {
        match self.peek() {
            Some(Token::Punct("!" | "~" | "-" | "+")) => {
                self.at += 1;
                self.unary()
            }
            Some(Token::Punct(punct @ ("*" | "&"))) => Err((
                Construct::RawMemory,
                format!("unary {punct} at token {}", self.at),
            )),
            Some(Token::Punct("(")) if matches!(self.peek_at(1), Some(Token::Identifier(word)) if is_type_word(word)) =>
            {
                self.at += 1;
                self.type_name()?;
                if self.is_punct("(") {
                    return Err((
                        Construct::FunctionPointer,
                        format!("a function type in a cast at token {}", self.at),
                    ));
                }
                self.expect_punct(")")?;
                self.unary()
            }
            _ => self.postfix(),
        }
    }

    fn postfix(&mut self) -> Result<(), Issue> {
        let callee = match self.peek() {
            Some(Token::Identifier(name)) => {
                let name = name.clone();
                self.at += 1;
                let calls = self.is_punct("(");
                let Some(what) = self.lookup(&name).cloned() else {
                    return Err((Construct::Undeclared, name));
                };
                if matches!(what, Name::FloatParameter(_)) {
                    return Err(syntax(
                        "a floating-point parameter must go through a raw-bit hook",
                    ));
                }
                if let Name::VectorLocal(lanes) = what {
                    if !self.eat_punct("[") {
                        return Err((Construct::RawMemory, format!("bare vector array {name}")));
                    }
                    if self.integer()? >= lanes {
                        return Err((Construct::RawMemory, format!("out-of-range lane of {name}")));
                    }
                    self.expect_punct("]")?;
                    return Ok(());
                }
                if self.is_punct("[") {
                    return Err((Construct::RawMemory, format!("indexing non-vector {name}")));
                }
                if !calls && matches!(what, Name::Extern(_) | Name::Own) {
                    return Err((Construct::FunctionValue, format!("{name} used as a value")));
                }
                Some((name, what))
            }
            Some(Token::Number(_)) => {
                self.at += 1;
                None
            }
            Some(Token::Punct("(")) => {
                self.at += 1;
                self.expression()?;
                self.expect_punct(")")?;
                None
            }
            _ => return Err(syntax(format!("expected an operand at token {}", self.at))),
        };
        if !self.is_punct("(") {
            return Ok(());
        }
        let Some((name, what)) = callee else {
            return Err((
                Construct::CallThroughValue,
                format!("a call through a value at token {}", self.at),
            ));
        };
        self.at += 1;
        if let Name::Extern(_) = what
            && let Some(lanes) = vector_hook_lanes(&name)
        {
            self.assignment()?;
            self.expect_punct(",")?;
            self.vector_buffer(lanes)?;
            self.expect_punct(",")?;
            if self.integer()? > 1 {
                return Err(syntax("invalid vector alignment operand"));
            }
            self.expect_punct(")")?;
        } else if let Name::Extern(_) = what
            && let Some(arguments) = float_buffer_arguments(&name)
        {
            for index in 0..arguments {
                if index != 0 {
                    self.expect_punct(",")?;
                }
                self.vector_buffer(8)?;
            }
            self.expect_punct(")")?;
        } else if let Name::Extern(_) = what
            && let Some(predicates) = float_mask_predicates(&name)
        {
            for _ in 0..3 {
                self.vector_buffer(8)?;
                self.expect_punct(",")?;
            }
            if self.integer()? >= predicates {
                return Err(syntax("invalid floating-point mask predicate"));
            }
            self.expect_punct(")")?;
        } else if let Name::Extern(_) = what
            && let Some(store) = f16_narrow_store(&name)
        {
            if store {
                self.assignment()?;
            } else {
                self.vector_buffer(8)?;
            }
            self.expect_punct(",")?;
            self.vector_buffer(8)?;
            self.expect_punct(",")?;
            if self.integer()? > 4 {
                return Err(syntax("invalid F16C rounding operand"));
            }
            self.expect_punct(")")?;
        } else if let Name::Extern(_) = what
            && let Some(hook) = scalar_float_hook(&name)
        {
            match hook {
                ScalarFloatHook::SignedToScalar(_) => {
                    self.vector_buffer(8)?;
                    self.expect_punct(",")?;
                    self.assignment()?;
                }
                ScalarFloatHook::UnsignedToScalar(_) => {
                    self.vector_buffer(8)?;
                    self.expect_punct(",")?;
                    self.vector_buffer(8)?;
                    self.expect_punct(",")?;
                    self.assignment()?;
                }
                ScalarFloatHook::Compare => {
                    self.vector_buffer(8)?;
                    self.expect_punct(",")?;
                    self.vector_buffer(8)?;
                }
                ScalarFloatHook::ScalarToInteger(_) => self.vector_buffer(8)?,
                ScalarFloatHook::RawBits { input, .. } => {
                    let parameter = self.identifier()?;
                    if !matches!(self.lookup(&parameter), Some(Name::FloatParameter(ty)) if ty == input)
                    {
                        return Err(syntax(
                            "a raw-bit hook requires a matching floating-point parameter",
                        ));
                    }
                }
            }
            self.expect_punct(")")?;
        } else if !self.eat_punct(")") {
            loop {
                self.assignment()?;
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.expect_punct(")")?;
        }
        self.calls.push((name, what));
        if self.is_punct("(") {
            return Err((
                Construct::CallThroughValue,
                format!("a call's result called at token {}", self.at),
            ));
        }
        Ok(())
    }

    fn vector_buffer(&mut self, lanes: u64) -> Result<(), Issue> {
        let buffer = self.identifier()?;
        if matches!(self.lookup(&buffer), Some(Name::VectorLocal(capacity)) if *capacity >= lanes) {
            Ok(())
        } else {
            Err((
                Construct::RawMemory,
                format!("invalid vector buffer {buffer}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(source: &str) -> Option<Construct> {
        check(source).err().map(|(kind, _)| kind)
    }

    fn wrap(body: &str) -> String {
        format!("uint64_t func_1000(uint64_t arg1) {{\n{body}\n}}\n")
    }

    #[test]
    fn native_packed_float_hooks_take_only_full_local_vectors() {
        let valid = wrap(
            "extern void aletheia_avx_add_ps128(void *, void *, void *);\n\
            uint32_t out[8] = {0}; uint32_t in[8] = {0};\n\
            aletheia_avx_add_ps128(out, out, in); return out[0];",
        );
        assert_eq!(kind(&valid), None);
        let contract = super::super::contract::read(&valid, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        for bad in [
            valid.replace("out[8]", "out[4]"),
            valid.replace("out, out, in", "arg1, out, in"),
            valid.replace("out, out, in", "out, out, in[0]"),
        ] {
            assert!(kind(&bad).is_some(), "{bad}");
        }
        let wrong_signature = valid.replace("void *, void *, void *", "uint64_t, void *, void *");
        let contract = super::super::contract::read(&wrong_signature, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
        let scalar_sqrt = valid.replace("aletheia_avx_add_ps128", "aletheia_avx_sqrt_sd");
        assert_eq!(kind(&scalar_sqrt), None);
        assert!(kind(&scalar_sqrt.replace("out, out, in", "out, in")).is_some());

        let legacy_estimate = valid.replace("aletheia_avx_add_ps128", "aletheia_rsqrt_ss");
        assert_eq!(kind(&legacy_estimate), None);
        assert!(kind(&legacy_estimate.replace("out, out, in", "out, arg1, in")).is_some());
        let packed_estimate = valid
            .replace("aletheia_avx_add_ps128", "aletheia_avx_rcp_ps256")
            .replace("void *, void *, void *", "void *, void *")
            .replace("out, out, in", "out, in");
        assert_eq!(kind(&packed_estimate), None);
        let contract = super::super::contract::read(&packed_estimate, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        let unsupported = packed_estimate.replace("rcp_ps256", "rcp_pd256");
        let contract = super::super::contract::read(&unsupported, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
    }

    #[test]
    fn native_scalar_return_hooks_have_fixed_prototypes() {
        let valid = "float func_1000(uint32_t arg1) {\n\
            extern float aletheia_f32_from_bits(uint32_t bits);\n\
            return aletheia_f32_from_bits(arg1);\n}";
        assert_eq!(kind(valid), None);
        let contract = super::super::contract::read(valid, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        let wrong = valid.replace("float aletheia_f32", "double aletheia_f32");
        let contract = super::super::contract::read(&wrong, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
        assert!(kind(&valid.replace("uint32_t arg1", "float arg1")).is_some());
    }

    #[test]
    fn scalar_abi_parameters_are_read_only_through_matching_bit_hooks() {
        let valid = "uint32_t func_1000(float arg1) {\n\
            extern uint32_t aletheia_f32_to_bits(float value);\n\
            return aletheia_f32_to_bits(arg1);\n}";
        assert_eq!(kind(valid), None);
        let contract = super::super::contract::read(valid, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        assert!(kind(&valid.replace("float arg1", "double arg1")).is_some());
        assert!(kind(&valid.replace("return aletheia_f32_to_bits(arg1)", "return arg1")).is_some());
        let wrong_hook = valid.replace("float value", "double value");
        let contract = super::super::contract::read(&wrong_hook, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
    }

    #[test]
    fn packed_conversion_hooks_require_full_scratch_buffers() {
        let valid = wrap(
            "extern void aletheia_vcvtpd2ps256(void *, void *);\n\
             uint32_t out[8] = {0}; uint32_t in[8] = {0};\n\
             aletheia_vcvtpd2ps256(out, in); return out[0];",
        );
        for name in ["aletheia_vcvtpd2ps256", "aletheia_cvtdq2pd"] {
            let source = valid.replace("aletheia_vcvtpd2ps256", name);
            assert_eq!(kind(&source), None);
            let contract = super::super::contract::read(&source, 0, 0).unwrap();
            assert_eq!(
                super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
                None
            );
            assert!(kind(&source.replace("out, in", "out, arg1")).is_some());
        }
        let unsupported = valid.replace("256", "512");
        let contract = super::super::contract::read(&unsupported, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
    }

    #[test]
    fn unsigned_scalar_hooks_require_exact_width_rounding_and_buffers() {
        let valid = wrap(
            "extern void aletheia_vcvtusi2ss_u64_ru(void *, void *, uint64_t);\n\
             extern uint32_t aletheia_vcvttss2usi_u32_sae(void *);\n\
             uint32_t out[8] = {0}; uint32_t merge[8] = {0};\n\
             aletheia_vcvtusi2ss_u64_ru(out, merge, arg1);\n\
             return aletheia_vcvttss2usi_u32_sae(out);",
        );
        assert_eq!(kind(&valid), None);
        let refusal = |source: &str| {
            let contract = super::super::contract::read(source, 0, 0).unwrap();
            super::super::contract::harness_refusal(&contract, &BTreeSet::new())
        };
        assert_eq!(refusal(&valid), None);
        for bad in [
            valid.replace("merge[8]", "merge[4]"),
            valid.replace("out, merge, arg1", "out, arg1, arg1"),
            valid.replace("u32_sae(out)", "u32_sae(out[0])"),
        ] {
            assert!(kind(&bad).is_some(), "{bad}");
        }
        for bad in [
            valid.replace("void *, void *, uint64_t", "void *, void *, uint32_t"),
            valid.replace("vcvtusi2ss_u64_ru", "vcvtusi2sd_u32_ru"),
            valid.replace("vcvttss2usi_u32_sae", "vcvttss2usi_u32_rd"),
        ] {
            assert!(refusal(&bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn fma3_hooks_require_a_supported_encoding_and_local_operands() {
        let valid = wrap(
            "extern void aletheia_vfmaddsub231pd256(void *, void *, void *);\n\
             uint32_t dest[8] = {0}; uint32_t second[8] = {0}; uint32_t third[8] = {0};\n\
             aletheia_vfmaddsub231pd256(dest, second, third); return dest[0];",
        );
        assert_eq!(kind(&valid), None);
        let check_contract = |source: &str| {
            let contract = super::super::contract::read(source, 0, 0).unwrap();
            super::super::contract::harness_refusal(&contract, &BTreeSet::new())
        };
        assert_eq!(check_contract(&valid), None);
        for invalid in [
            valid.replace("dest, second, third", "dest, arg1, third"),
            valid.replace("third[8]", "third[4]"),
            valid.replace("dest, second, third", "dest, second"),
        ] {
            assert!(kind(&invalid).is_some(), "{invalid}");
        }
        for invalid in [
            valid.replace("231pd256", "231sd"),
            valid.replace("231pd256", "312pd256"),
            valid.replace("231pd256", "231pd512"),
            valid.replace("(void *, void *, void *)", "(void *, uint64_t, void *)"),
        ] {
            assert!(check_contract(&invalid).is_some(), "{invalid}");
        }
    }

    #[test]
    fn float_mask_hooks_require_bounded_predicate_literals() {
        let valid = wrap(
            "extern void aletheia_cmp_mask_ps128(void *, void *, void *, uint32_t);\n\
            uint32_t vec[8] = {0}; aletheia_cmp_mask_ps128(vec, vec, vec, 7u); return vec[0];",
        );
        assert_eq!(kind(&valid), None);
        let contract = super::super::contract::read(&valid, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        for expression in ["8u", "arg1", "7u + 0u"] {
            assert!(kind(&valid.replace("7u", expression)).is_some());
        }
        let vex = valid.replace("aletheia_cmp_mask_ps128", "aletheia_vcmp_mask_ps256");
        assert_eq!(kind(&vex.replace("7u", "31u")), None);
        assert!(kind(&vex.replace("7u", "32u")).is_some());
        assert_eq!(
            kind(&valid.replace("vec, vec", "arg1, vec")),
            Some(Construct::RawMemory)
        );
        let wrong = valid.replace("void *, uint32_t", "void *, uint64_t");
        let contract = super::super::contract::read(&wrong, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
    }

    #[test]
    fn f16c_narrowing_hooks_check_rounding_and_operand_roles() {
        let register = wrap(
            "extern void aletheia_vcvtps2ph256(void *, void *, uint32_t);\n\
             uint32_t out[8] = {0}; uint32_t in[8] = {0};\n\
             aletheia_vcvtps2ph256(out, in, 4u); return out[0];",
        );
        let store = wrap(
            "extern void aletheia_store_f16_128(uint64_t, void *, uint32_t);\n\
             uint32_t in[8] = {0}; aletheia_store_f16_128(arg1 + 1u, in, 0u); return in[0];",
        );
        for valid in [&register, &store] {
            assert_eq!(kind(valid), None);
            let contract = super::super::contract::read(valid, 0, 0).unwrap();
            assert_eq!(
                super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
                None
            );
        }
        for invalid in [
            register.replace("out, in", "arg1, in"),
            register.replace("out[8]", "out[4]"),
            register.replace("4u", "5u"),
            store.replace("arg1 + 1u, in", "in, arg1"),
            store.replace("in, 0u", "in, arg1"),
        ] {
            assert!(kind(&invalid).is_some(), "{invalid}");
        }
        let bad_prototype = store.replace("(uint64_t, void *,", "(void *, void *,");
        let contract = super::super::contract::read(&bad_prototype, 0, 0).unwrap();
        assert!(super::super::contract::harness_refusal(&contract, &BTreeSet::new()).is_some());
    }

    #[test]
    fn vector_scratch_stays_local_and_constant_indexed() {
        let valid = wrap(
            "extern void load_v256(uint64_t address, void *lanes, uint32_t aligned);
             extern void store_v128(uint64_t address, void *lanes, uint32_t aligned);
             uint32_t vec[8] = {0};
             load_v256(arg1, vec, 0u);
             vec[2] = vec[1] + 1u;
             store_v128(arg1, vec, 1u);
             return vec[7];",
        );
        assert!(check(&valid).is_ok());
        let contract = super::super::contract::read(&valid, 0, 0).unwrap();
        assert_eq!(
            super::super::contract::harness_refusal(&contract, &BTreeSet::new()),
            None
        );
        for (from, to) in [
            ("vec[8]", "vec[4]"),
            ("vec[7]", "vec[8]"),
            ("vec[1]", "vec[arg1]"),
            ("return vec[7]", "return (uint64_t)vec"),
            ("load_v256(arg1, vec, 0u)", "load_v256(arg1, arg1, 0u)"),
            ("uint32_t vec[8]", "goto after; uint32_t vec[8]"),
            ("vec[8] = {0}", "vec[8] = {1}"),
        ] {
            let invalid = valid.replace(from, to);
            assert!(check(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn the_lexer_follows_the_translation_phases() {
        // A splice inside a keyword makes the keyword.
        assert_eq!(
            lex("typ\\\nedef"),
            [Token::Identifier("typedef".to_owned())]
        );
        assert_eq!(
            lex("ret\\\r\nurn"),
            [Token::Identifier("return".to_owned())]
        );
        // A splice ends a line comment only where C says so.
        assert_eq!(lex("// a \\\nb\nc"), [Token::Identifier("c".to_owned())]);
        // pp-numbers: an exponent sign belongs to the number.
        assert_eq!(lex("1e+5"), [Token::Number(None)]);
        assert_eq!(
            lex("0x10ULL+1"),
            [
                Token::Number(Some(16)),
                Token::Punct("+"),
                Token::Number(Some(1))
            ]
        );
        assert_eq!(lex("0x10i64"), [Token::Number(None)]);
        assert_eq!(lex("017"), [Token::Number(Some(15))]);
        // Maximal munch: digraphs and multi-character punctuators.
        assert_eq!(lex("<:"), [Token::Punct("<:")]);
        assert_eq!(lex("%:%:"), [Token::Punct("%:%:")]);
        assert_eq!(lex("<<="), [Token::Punct("<<=")]);
        assert!(matches!(
            lex("??=")[0],
            Token::Refused(Construct::Trigraph, _)
        ));
        assert!(matches!(
            lex("a\rb")[0],
            Token::Refused(Construct::Character, _)
        ));
        assert!(matches!(
            lex("a\u{c}b")[0],
            Token::Refused(Construct::Character, _)
        ));
        assert!(matches!(
            lex("\"x\"")[0],
            Token::Refused(Construct::Literal, _)
        ));
        assert!(matches!(
            lex("a \\ b")[1],
            Token::Refused(Construct::Token, _)
        ));
        assert!(matches!(lex("$")[0], Token::Refused(Construct::Token, _)));
    }

    /// The renderer's forms are accepted, with every extern and call read
    /// from the tokens.
    #[test]
    fn the_renderer_forms_are_in_the_subset() {
        let source = "uint32_t func_11b0(uint64_t arg1, void *arg2) {\n    uint32_t local_home_8;\n    extern uint32_t aletheia_call_1170(uint32_t, void *, uint32_t);\n\textern uint32_t load_u32(uint64_t address);\n    uint32_t cmp_1_left, cmp_1_right;\n    uint64_t v9 = (uint64_t)arg1;\n    uint8_t cond_1;\n    /* flat control flow */\n    cmp_1_left = load_u32((uint64_t)(uint64_t)((uint64_t)arg1 + (uint64_t)0x4ULL)), cmp_1_right = (uint32_t)0x0ULL;\n    cond_1 = load_u32((uint64_t)arg1) == (uint32_t)0x67ULL;\n    if ((((uint64_t)v9 != 0) ? (v9 = v9, 1) : 0)) {\n        goto L_1800011c0;\n    }\n    switch ((uint32_t)v9) {\n        case 10: {\n            v9 = ((uint64_t)v9 & 0xffffffffffffff00ULL) | ((uint64_t)(uint8_t)((uint32_t)v9 != 0) << 0);\n        }\n        default: {\n            break;\n        }\n    }\n    do {\n    } while ((uint64_t)v9 != 0);\n    while (1) {\n        break;\n    }\nL_1800011c0:\n    local_home_8 = (uint32_t)(!(cmp_1_left == cmp_1_right) ? -1 : ~0);\n    return aletheia_call_1170((uint32_t)v9, (void *)(uint64_t)arg2, (uint32_t)local_home_8) + func_11b0(arg1, arg2) * (uint32_t)cond_1;\n}\n";
        let parsed = check(source).unwrap();
        assert_eq!(parsed.definition.name, "func_11b0");
        assert_eq!(parsed.definition.parameters, ["uint64_t", "void *"]);
        let names: Vec<&str> = parsed
            .externs
            .iter()
            .map(|hook| hook.name.as_str())
            .collect();
        assert_eq!(names, ["aletheia_call_1170", "load_u32"]);
        assert_eq!(
            parsed.externs[0].parameters,
            ["uint32_t", "void *", "uint32_t"]
        );
        let callees: Vec<&str> = parsed.calls.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            callees,
            ["load_u32", "load_u32", "aletheia_call_1170", "func_11b0"]
        );
    }

    #[test]
    fn continue_requires_an_enclosing_while_or_do_loop() {
        for body in [
            "while (arg1) { if (arg1) { arg1 = 0; continue; } } return arg1;",
            "do { continue; } while (0); return arg1;",
            "while (arg1) { switch (arg1) { default: arg1 = 0; continue; } } return arg1;",
            "do { arg1 = 0; continue; } while (((void)(volatile unsigned char){0}, 1));",
        ] {
            assert!(check(&wrap(body)).is_ok(), "{body}");
        }
        for body in [
            "continue; return arg1;",
            "switch (arg1) { default: continue; } return arg1;",
            "while (arg1) { while (arg1) { break; } break; } continue;",
            "uint32_t continue; return arg1;",
            "while (arg1) continue arg1;",
        ] {
            assert_eq!(
                check(&wrap(body)).unwrap_err().0,
                Construct::Syntax,
                "{body}"
            );
        }
    }

    #[test]
    fn exact_do_while_progress_condition_is_accepted() {
        for body in [
            "do {} while (((void)(volatile unsigned char){0}, 1)); return arg1;",
            "do { do {} while (((void)(volatile unsigned char){0}, 1)); } while (arg1); return arg1;",
            "do {} while ( /* proof */ ((void)(volatile unsigned char){ 0 }, 1) ); return arg1;",
            "do { continue; } while (((arg1 = 0), ((void)(volatile unsigned char){0}, 1)));",
            "do {} while (((arg1 = 0, arg1 = 1), (arg1 = 2), ((void)(volatile unsigned char){0}, 1)));",
        ] {
            assert!(check(&wrap(body)).is_ok(), "{body}");
        }
    }

    #[test]
    fn progress_condition_requires_a_directly_braced_do_body() {
        assert!(check(&wrap("do arg1 = arg1 ^ 1; while (0); return arg1;")).is_ok());
        for body in [
            "while (((void)(volatile unsigned char){0}, 1));",
            "do arg1 = arg1 ^ 1; while (((void)(volatile unsigned char){0}, 1));",
            "do lbl: while (((void)(volatile unsigned char){0}, 1)); while (0); return arg1;",
        ] {
            // The exact lexical match still reaches the normal condition parser.
            assert_eq!(
                check(&wrap(body)).err(),
                Some((Construct::Undeclared, "volatile".to_owned())),
                "{body}",
            );
        }
    }

    #[test]
    fn exact_progress_condition_cannot_move_or_mutate() {
        for body in [
            "if (((void)(volatile unsigned char){0}, 1)) {}",
            "switch (((void)(volatile unsigned char){0}, 1)) {}",
            "return ((void)(volatile unsigned char){0}, 1);",
            "do {} while ((((void)(volatile unsigned char){0}, 1)));",
            "do {} while ((void)(volatile unsigned char){0}, 1);",
            "do {} while (((void)(volatile unsigned char){0}, 1) || arg1);",
            "do {} while (((void)(volatile unsigned char){0}, 1)) + 1;",
            "do {} while (((void)(unsigned volatile char){0}, 1));",
            "do {} while (((void)(volatile unsigned char *){0}, 1));",
            "do {} while (((void)(volatile unsigned char){1}, 1));",
            "do {} while (((void)(volatile unsigned char){(0)}, 1));",
            "do {} while (((void)(volatile unsigned char){0x0}, 1));",
            "do {} while (((void)(volatile unsigned char){0U}, 1));",
            "do {} while (((void)(volatile unsigned char){0}, 0));",
            "do {} while (((void)(volatile unsigned char){0}, 01));",
            "do {} while (((void)(volatile unsigned char){0}, 1U));",
            "do {} while (((void)(volatile unsigned char){0}, arg1));",
            "while (((arg1 = 0), ((void)(volatile unsigned char){0}, 1)));",
            "do arg1 = 0; while (((arg1 = 0), ((void)(volatile unsigned char){0}, 1)));",
            "do {} while ((arg1 = 0, ((void)(volatile unsigned char){0}, 1)));",
            "do {} while (((arg1 = 0), ((void)(volatile unsigned char){0}, 1) + 2));",
            "do {} while (((arg1 = 0), ((void)(volatile unsigned char){0}, 1), (arg1 = 2)));",
            "do {} while (((uint32_t x = 0), ((void)(volatile unsigned char){0}, 1)));",
            "do {} while (((unknown = 0), ((void)(volatile unsigned char){0}, 1)));",
            "do {} while (((arg1 = 0), ((void)(volatile unsigned char){0U}, 1)));",
            "do {} while (((void)(volatile unsigned char){0}, 1)); volatile uint8_t x;",
        ] {
            assert!(check(&wrap(body)).is_err(), "{body}");
        }
    }

    #[test]
    fn progress_condition_keeps_the_original_tokens_for_compiler_checks() {
        let source = wrap("do {} while (((void)(volatile unsigned char){0}, 1)); return arg1;");
        let tokens = lex(&source);
        for word in ["do", "while", "void", "volatile", "unsigned", "char"] {
            assert!(tokens.contains(&Token::Identifier(word.into())));
            let macros = BTreeSet::from([word.to_owned()]);
            assert_eq!(
                macro_issue(&source, &macros).map(|(kind, _)| kind),
                Some(Construct::MacroName),
            );
        }
        assert_eq!(
            token_issue(&tokens).map(|(kind, _)| kind),
            Some(Construct::Keyword)
        );
        assert_ne!(tokens, lex(&source.replace("volatile", "const")));
        assert_ne!(tokens, lex(&source.replace("{0}", "{1}")));
        assert_eq!(
            kind(&source.replace("do {}", "#define char int\ndo {}")),
            Some(Construct::Define),
        );
    }

    /// Steps 1 to 4: each token-level rule refuses with its own kind.
    #[test]
    fn token_rules_refuse_with_their_kinds() {
        for (body, expected) in [
            ("    return arg1 ??- 1;", Construct::Trigraph),
            ("    return arg1\u{c};", Construct::Character),
            ("    return arg1;\r ", Construct::Character),
            ("    return arg1 <: 0 :>;", Construct::Digraph),
            ("%:define X 1\n    return arg1;", Construct::Digraph),
            ("    return \"x\" != 0;", Construct::Literal),
            ("    return 'x';", Construct::Literal),
            ("    return 1.5;", Construct::Literal),
            ("    return 1e+5;", Construct::Literal),
            ("    return 0x10i64;", Construct::Literal),
            ("    return arg1[0];", Construct::RawMemory),
            ("    arg1++;\n    return arg1;", Construct::Token),
            ("    arg1 += 1;\n    return arg1;", Construct::Token),
            ("    return arg1 \\ 1;", Construct::Token),
            ("#include <windows.h>\n    return arg1;", Construct::Include),
            ("#define arg1 0\n    return arg1;", Construct::Define),
            (
                "#pragma comment(lib, \"x\")\n    return arg1;",
                Construct::Preprocessor,
            ),
            ("    _Pragma(\"x\") return arg1;", Construct::Preprocessor),
            ("    __asm int 3", Construct::InlineAsm),
            ("    asm(\"int3\");", Construct::InlineAsm),
            ("    typ\\\nedef uint64_t F(uint64_t);", Construct::Typedef),
            ("    __typeof__(func_1000) *v1;", Construct::Typeof),
            ("    typeof(&func_1000) v1;", Construct::Typeof),
            (
                "    __decl\\\nspec(thread) uint64_t v;",
                Construct::Declspec,
            ),
            (
                "    static uint64_t v1;\n    return v1;",
                Construct::Keyword,
            ),
            ("    for (;;) {}", Construct::Keyword),
            ("    return sizeof(arg1);", Construct::Keyword),
            ("    return __LINE__;", Construct::ReservedIdentifier),
            (
                "    uint64_t _v;\n    return _v;",
                Construct::ReservedIdentifier,
            ),
            (
                "    __try { } __except(1) { }",
                Construct::ReservedIdentifier,
            ),
            ("    return aletheia_rt_image_base;", Construct::RuntimeName),
        ] {
            assert_eq!(kind(&wrap(body)), Some(expected), "{body}");
        }
    }

    /// Step 5: structure. Externs are read from the tokens wherever they
    /// stand, and every structural rule refuses with its own kind.
    #[test]
    fn structure_rules_refuse_with_their_kinds() {
        // An extern after other code on its line, or tab-indented, is read.
        let source = wrap(
            "    uint64_t v1; extern uint8_t load_u8(uint64_t address);\n\textern void store_u8(uint64_t address, uint8_t value);\n    v1 = load_u8(arg1);\n    store_u8(arg1, (uint8_t)v1);\n    return v1;",
        );
        let parsed = check(&source).unwrap();
        assert_eq!(parsed.externs.len(), 2);
        for (body, expected) in [
            (
                "    uint64_t (*v1)(uint64_t) = 0;\n    return arg1;",
                Construct::FunctionPointer,
            ),
            (
                "    return ((uint64_t (*)(uint64_t))arg1)(arg1);",
                Construct::FunctionPointer,
            ),
            (
                "    extern uint64_t aletheia_call_1(uint64_t (*)(void));\n    return arg1;",
                Construct::FunctionPointer,
            ),
            ("    return (arg1)(arg1);", Construct::CallThroughValue),
            (
                "    extern uint64_t load_u64(uint64_t address);\n    return load_u64(arg1)(arg1);",
                Construct::CallThroughValue,
            ),
            ("    return helper(arg1);", Construct::Undeclared),
            ("    return arg2;", Construct::Undeclared),
            ("    goto L_1;", Construct::Undeclared),
            (
                "    uint64_t arg1;\n    return arg1;",
                Construct::Redeclared,
            ),
            (
                "    uint64_t v1;\n    {\n        uint64_t v1;\n    }\n    return v1;",
                Construct::Redeclared,
            ),
            ("L_1:\nL_1:\n    return arg1;", Construct::Redeclared),
            (
                "    extern uint64_t func_1000(uint64_t);\n    return arg1;",
                Construct::Redeclared,
            ),
            (
                "    extern uint64_t load_u64(uint64_t address);\n    extern uint32_t load_u64(uint64_t address);\n    return arg1;",
                Construct::Redeclared,
            ),
            (
                "    extern uint64_t image_base;\n    return arg1;",
                Construct::Extern,
            ),
            (
                "    uint32_t toupper(uint32_t);\n    return arg1;",
                Construct::Extern,
            ),
            ("    return *(uint64_t)arg1;", Construct::RawMemory),
            (
                "    uint64_t v1;\n    return (uint64_t)&v1;",
                Construct::RawMemory,
            ),
            (
                "    extern uint64_t load_u64(uint64_t address);\n    return (uint64_t)load_u64;",
                Construct::FunctionValue,
            ),
            ("    return (uint64_t)func_1000;", Construct::FunctionValue),
            ("    return (uint8_t *)arg1 != 0;", Construct::Syntax),
            ("    return arg1 +;", Construct::Syntax),
            ("    return arg1", Construct::Syntax),
        ] {
            assert_eq!(kind(&wrap(body)), Some(expected), "{body}");
        }
        for (source, expected) in [
            (
                "int x;\nuint64_t func_1(void) {\n    return 0;\n}\n",
                Construct::Keyword,
            ),
            (
                "v1;\nuint64_t func_1(void) {\n    return 0;\n}\n",
                Construct::FileScope,
            ),
            (
                "uint64_t func_1(void) {\n    return 0;\n}\nuint64_t x;\n",
                Construct::FileScope,
            ),
            ("uint64_t func_1(void);\n", Construct::FileScope),
            (
                "uint64_t (func_1)(void) {\n    return 0;\n}\n",
                Construct::FunctionPointer,
            ),
            (
                "uint64_t func_1(void) {\n    return 0;\n",
                Construct::Syntax,
            ),
        ] {
            assert_eq!(kind(source), Some(expected), "{source}");
        }
        // A name in a sibling block is not visible, so it is no
        // redeclaration; an identical extern prototype is accepted again.
        let siblings = wrap(
            "    {\n        uint64_t v1 = arg1;\n    }\n    {\n        uint64_t v1 = arg1;\n    }\n    extern uint8_t load_u8(uint64_t address);\n    {\n        extern uint8_t load_u8(uint64_t address);\n        return load_u8(arg1);\n    }",
        );
        assert_eq!(check(&siblings).map(|parsed| parsed.externs.len()), Ok(1));
    }

    /// Round 7 (WP8 round 6 review): the evasion samples of
    /// `WP8-round6-review/evade/` that the round 6 subset accepted. With no
    /// system header in the unit, `CONCURRENCYSAL_H` is an ordinary name
    /// (e01 is plain arithmetic), but an assignment target must be a plain
    /// declared name (e02), a name has one meaning in the whole function
    /// (e03, e07), and a macro of the translation unit is refused wherever
    /// it stands (e01 under the old header, e15, e16).
    #[test]
    fn round6_review_evasions_are_refused() {
        let e01 = "uint64_t func_1000(uint64_t arg1) {\n    uint64_t CONCURRENCYSAL_H;\n    uint8_t v1;\n    v1 = 0u;\n    return CONCURRENCYSAL_H * (CONCURRENCYSAL_H & v1 + (arg1 - (uint64_t)(CONCURRENCYSAL_H & v1)));\n}\n";
        let e02 = "void func_1000(uint64_t arg1, uint64_t arg2) {\n    uint64_t CONCURRENCYSAL_H;\n    uint8_t v1;\n    v1 = 0u;\n    CONCURRENCYSAL_H * (CONCURRENCYSAL_H & v1 + (arg1 - (uint64_t)(CONCURRENCYSAL_H & v1))) = (uint8_t)arg2;\n}\n";
        let e03 = "uint64_t func_1000(uint64_t arg1) {\n    {\n        extern uint64_t load_u64(uint64_t address);\n        arg1 = load_u64(arg1);\n    }\n    {\n        extern uint64_t load_u64(uint64_t address, uint64_t extra);\n        arg1 = load_u64(arg1, arg1);\n    }\n    return arg1;\n}\n";
        let e07 = "uint64_t func_1000(uint64_t arg1) {\n    {\n        uint64_t load_u64 = arg1;\n        arg1 = load_u64 + 1u;\n    }\n    extern uint64_t load_u64(uint64_t address);\n    return load_u64(arg1);\n}\n";
        let e15 = "uint64_t func_1000(uint64_t arg1) {\n    switch (arg1) {\n    case 1:\n        return 3u;\nNDEBUG:\n        return 4u;\n    }\n    return arg1;\n}\n";
        let e16 =
            "uint64_t func_1000(uint64_t arg1, uint64_t CONCURRENCYSAL_H) {\n    return arg1;\n}\n";
        assert!(check(e01).is_ok());
        assert_eq!(kind(e02), Some(Construct::Lvalue));
        assert_eq!(kind(e03), Some(Construct::Redeclared));
        assert_eq!(kind(e07), Some(Construct::Redeclared));
        // The run's macro set: the /D names (and, were a header back in the
        // unit, its macros too).
        let flags = BTreeSet::from(["NDEBUG".to_owned(), "ALETHEIA_RT_LEVEL".to_owned()]);
        let header = BTreeSet::from(["CONCURRENCYSAL_H".to_owned()]);
        assert_eq!(macro_issue(e01, &flags), None);
        assert_eq!(
            macro_issue(e01, &header).map(|(kind, _)| kind),
            Some(Construct::MacroName)
        );
        assert_eq!(
            macro_issue(e15, &flags).map(|(kind, _)| kind),
            Some(Construct::MacroName)
        );
        assert_eq!(
            macro_issue(e16, &header).map(|(kind, _)| kind),
            Some(Construct::MacroName)
        );
        // A macro name only in a comment is no use of it.
        assert_eq!(
            macro_issue(
                "/* NDEBUG */ uint64_t func_1(void) {\n    return 0u;\n}\n",
                &flags
            ),
            None
        );
        // Assignment targets: a plain parameter or local only.
        for body in [
            "    (arg1) = 1u;\n    return arg1;",
            "    extern uint64_t load_u64(uint64_t address);\n    load_u64(arg1) = 1u;\n    return arg1;",
            "    arg1 + 0u = 1u;\n    return arg1;",
        ] {
            assert_eq!(kind(&wrap(body)), Some(Construct::Lvalue), "{body}");
        }
        assert!(
            check(&wrap(
                "    uint64_t v1, v2;\n    v1 = v2 = arg1, v2 = (v1 = 2u, 3u);\n    return v1;"
            ))
            .is_ok()
        );
    }

    /// Round 8 (WP8 round 7 review, Low 1): a declared name that is a
    /// prelude type name shadows the typedef, so the subset and `cl` would
    /// read `(uint8_t) - arg1` differently (a cast, a subtraction). Every
    /// such declaration is refused (the review's evade7 samples e01, e02,
    /// e03, e04, e17, e20, e21, and a hook parameter).
    #[test]
    fn type_names_are_never_declared_names() {
        for source in [
            "uint64_t func_1000(uint64_t arg1) {\n    uint64_t uint8_t = 5u;\n    return (uint8_t) - arg1;\n}\n",
            "uint64_t func_1000(uint64_t uint32_t) {\n    return (uint32_t) + 1u;\n}\n",
            "uint64_t func_1000(uint64_t arg1) {\n    uint64_t uint8_t = arg1;\n    return (uint8_t)(arg1);\n}\n",
            "uint64_t func_1000(void * uint16_t) {\n    return (uint64_t)(uint16_t)(0);\n}\n",
            "uint64_t uint32_t(uint64_t arg1) {\n    return arg1;\n}\n",
            "uint64_t func_1000(uint64_t arg1) {\n    uint64_t uint64_t = arg1;\n    goto uint64_t;\nuint64_t:\n    return uint64_t;\n}\n",
            "uint64_t func_1000(uint64_t arg1) {\n    uint64_t uint8_t = arg1;\n    {\n        uint8_t v = (uint8_t)arg1;\n        return v;\n    }\n}\n",
            "uint64_t func_1000(uint64_t arg1) {\n    extern uint8_t load_u8(uint64_t int64_t);\n    return load_u8(arg1);\n}\n",
        ] {
            assert_eq!(kind(source), Some(Construct::TypeName), "{source}");
        }
        // Type names used as types are untouched.
        assert!(check("uint64_t func_1000(uint64_t arg1) {\n    uint8_t v1 = (uint8_t)arg1;\n    return (uint64_t)v1 - arg1;\n}\n").is_ok());
    }

    /// Step 6: every extern a hook of a known family, every callee a
    /// declared hook or the own name.
    #[test]
    fn calls_reach_only_hooks_and_the_own_definition() {
        for (body, expected) in [
            (
                "    extern uint64_t memcpy(uint64_t, uint64_t, uint64_t);\n    return memcpy(arg1, arg1, 8u);",
                Construct::Extern,
            ),
            (
                "    extern uint64_t aletheia_indirect_9(uint64_t);\n    return arg1;",
                Construct::Extern,
            ),
            (
                "    extern uint64_t aletheia_call_1A(uint64_t);\n    return arg1;",
                Construct::Extern,
            ),
            (
                "    extern uint64_t aletheia_image_address(uint32_t rva);\n    void *v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);\n    return v1(arg1);",
                Construct::Callee,
            ),
            ("    return arg1(arg1);", Construct::Callee),
        ] {
            assert_eq!(kind(&wrap(body)), Some(expected), "{body}");
        }
        // The parse alone reads an unknown hook (the harness refuses it).
        let unknown = wrap("    extern uint64_t aletheia_indirect_9(uint64_t);\n    return arg1;");
        assert_eq!(
            parse(&unknown).unwrap().externs[0].name,
            "aletheia_indirect_9"
        );
        // Recursion through the own name, and hooks of every family.
        let good = wrap(
            "    extern uint64_t aletheia_call_1070(uint64_t);\n    extern uint64_t aletheia_image_address(uint32_t rva);\n    extern void aletheia_import_vcruntime140__memset(uint64_t, uint32_t, uint64_t);\n    extern uint64_t load_u64(uint64_t address);\n    aletheia_import_vcruntime140__memset(arg1, 0u, 8u);\n    return func_1000(arg1 - 1u) + aletheia_call_1070(load_u64(aletheia_image_address((uint32_t)0x30b0ULL)));",
        );
        assert_eq!(check(&good).map(|parsed| parsed.calls.len()), Ok(5));
    }
}
