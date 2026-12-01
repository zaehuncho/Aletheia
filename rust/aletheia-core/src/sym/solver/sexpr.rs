//! Bounded SMT-LIB 2 s-expression reader for solver output (T09-P2).
//!
//! The solver is an external process, so everything it prints is hostile
//! input. [`parse`] reads exactly one datum, [`parse_all`] a sequence, and
//! [`Reader`] frames a byte stream into data as it arrives, so a response
//! split across pipe reads is parsed once, in linear time.
//!
//! The lexicon is SMT-LIB 2.6 restricted to ASCII: numerals (no leading
//! zeros), decimals, `#x` and `#b` literals, string literals with `""` as the
//! escaped quote, simple and `|quoted|` symbols, keywords, and `;` comments.
//! A bare atom must be followed by whitespace, a parenthesis, a quote, a bar,
//! a semicolon, or the end. Anything else is an error, never a panic.
//!
//! Limits ([`SexprLimits`]): nesting depth (64 by default), bytes per datum
//! and per pending buffer (4 MiB by default), and nodes per datum (262,144 by
//! default). Every pass is iterative; recursion in `Drop` is bounded by the
//! depth limit.

use std::fmt;

/// Default nesting limit.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default byte limit.
pub const DEFAULT_MAX_BYTES: usize = 4 << 20;
/// Default node limit.
pub const DEFAULT_MAX_NODES: usize = 1 << 18;

/// Limits on one datum, and on the bytes a [`Reader`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SexprLimits {
    /// Most nested lists; 64 allows `(` 64 times before the first `)`.
    pub max_depth: usize,
    /// Most bytes in one datum, or pending in a [`Reader`].
    pub max_bytes: usize,
    /// Most atoms plus lists in one datum.
    pub max_nodes: usize,
}

impl Default for SexprLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_bytes: DEFAULT_MAX_BYTES,
            max_nodes: DEFAULT_MAX_NODES,
        }
    }
}

/// One datum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sexpr {
    Atom(Atom),
    List(Vec<Sexpr>),
}

/// An atom, with its text decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Atom {
    /// Decimal digits.
    Numeral(String),
    /// `digits.digits`.
    Decimal(String),
    /// The digits after `#x`.
    Hex(String),
    /// The digits after `#b`.
    Binary(String),
    /// The content of a string literal, with `""` decoded to `"`.
    String(String),
    /// A simple symbol, or the content of a quoted symbol (they denote the
    /// same symbol in SMT-LIB).
    Symbol(String),
    /// A keyword without its colon.
    Keyword(String),
}

/// Why input was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SexprError {
    #[error("s-expression input exceeds {limit} bytes")]
    TooLarge { limit: usize },
    #[error("s-expression nesting exceeds {limit} levels")]
    TooDeep { limit: usize },
    #[error("s-expression has more than {limit} nodes")]
    TooManyNodes { limit: usize },
    #[error("unexpected byte {byte:#04x} at offset {offset}")]
    InvalidByte { offset: usize, byte: u8 },
    #[error("malformed token at offset {offset}")]
    InvalidToken { offset: usize },
    #[error("unbalanced ')' at offset {offset}")]
    Unbalanced { offset: usize },
    #[error("input ends inside an s-expression")]
    Unterminated,
    #[error("no s-expression in the input")]
    Empty,
    #[error("unexpected data after the s-expression at offset {offset}")]
    Trailing { offset: usize },
}

impl Sexpr {
    /// The symbol's name, for a symbol atom.
    pub fn as_symbol(&self) -> Option<&str> {
        match self {
            Self::Atom(Atom::Symbol(symbol)) => Some(symbol),
            _ => None,
        }
    }

    /// The datum printed back as SMT-LIB text, cut after `max_len` bytes
    /// (with `...` appended), for diagnostics.
    pub fn summary(&self, max_len: usize) -> String {
        enum Item<'a> {
            Node(&'a Sexpr),
            Space,
            Close,
        }
        let mut out = String::new();
        let mut stack = vec![Item::Node(self)];
        while let Some(item) = stack.pop() {
            if out.len() > max_len {
                out.truncate(max_len);
                out.push_str("...");
                return out;
            }
            match item {
                Item::Space => out.push(' '),
                Item::Close => out.push(')'),
                Item::Node(Self::Atom(atom)) => out.push_str(&atom.to_string()),
                Item::Node(Self::List(items)) => {
                    out.push('(');
                    stack.push(Item::Close);
                    for (index, item) in items.iter().enumerate().rev() {
                        stack.push(Item::Node(item));
                        if index > 0 {
                            stack.push(Item::Space);
                        }
                    }
                }
            }
        }
        if out.len() > max_len {
            out.truncate(max_len);
            out.push_str("...");
        }
        out
    }
}

impl fmt::Display for Atom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeral(text) | Self::Decimal(text) => f.write_str(text),
            Self::Hex(digits) => write!(f, "#x{digits}"),
            Self::Binary(digits) => write!(f, "#b{digits}"),
            Self::String(text) => write!(f, "\"{}\"", text.replace('"', "\"\"")),
            Self::Keyword(name) => write!(f, ":{name}"),
            Self::Symbol(name) => {
                let simple = name.bytes().next().is_some_and(is_symbol_start)
                    && name.bytes().all(is_symbol_char);
                if simple {
                    f.write_str(name)
                } else {
                    write!(f, "|{name}|")
                }
            }
        }
    }
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn is_symbol_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"~!@$%^&*_-+=<>.?/".contains(&byte)
}

fn is_symbol_start(byte: u8) -> bool {
    is_symbol_char(byte) && !byte.is_ascii_digit()
}

/// Bytes that continue a bare atom while framing a stream.
fn is_atom_char(byte: u8) -> bool {
    is_symbol_char(byte) || byte == b'#' || byte == b':'
}

fn is_delimiter(byte: u8) -> bool {
    is_whitespace(byte) || matches!(byte, b'(' | b')' | b'"' | b'|' | b';')
}

/// A lexical token.
pub(crate) enum Token {
    Open,
    Close,
    Atom(Atom),
}

/// Tokens of a complete input, with their byte offsets.
pub(crate) struct Lexer<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn invalid_byte(&self, offset: usize) -> SexprError {
        SexprError::InvalidByte {
            offset,
            byte: self.input.get(offset).copied().unwrap_or(0),
        }
    }

    /// The next token, or `None` at the end of the input.
    pub(crate) fn next_token(&mut self) -> Result<Option<(usize, Token)>, SexprError> {
        loop {
            match self.peek() {
                None => return Ok(None),
                Some(byte) if is_whitespace(byte) => self.pos += 1,
                Some(b';') => {
                    while let Some(byte) = self.peek() {
                        if byte == b'\n' || byte == b'\r' {
                            break;
                        }
                        if !is_printable(byte) && byte != b'\t' {
                            return Err(self.invalid_byte(self.pos));
                        }
                        self.pos += 1;
                    }
                }
                Some(_) => break,
            }
        }
        let start = self.pos;
        let byte = self.input[start];
        let token = match byte {
            b'(' => {
                self.pos += 1;
                return Ok(Some((start, Token::Open)));
            }
            b')' => {
                self.pos += 1;
                return Ok(Some((start, Token::Close)));
            }
            b'"' => {
                return self
                    .string(start)
                    .map(|atom| Some((start, Token::Atom(atom))));
            }
            b'|' => {
                return self
                    .quoted(start)
                    .map(|atom| Some((start, Token::Atom(atom))));
            }
            b'#' => self.radix(start)?,
            b':' => {
                self.pos += 1;
                let name = self.take(is_symbol_char);
                if name.is_empty() {
                    return Err(self.after_atom_error(start));
                }
                Atom::Keyword(name)
            }
            b'0'..=b'9' => self.number(start)?,
            _ if is_symbol_start(byte) => Atom::Symbol(self.take(is_symbol_char)),
            _ => return Err(self.invalid_byte(start)),
        };
        match self.peek() {
            None => {}
            Some(next) if is_delimiter(next) => {}
            Some(_) => return Err(self.after_atom_error(start)),
        }
        Ok(Some((start, Token::Atom(token))))
    }

    /// The error for a bare atom followed by a byte that cannot follow it.
    fn after_atom_error(&self, start: usize) -> SexprError {
        match self.peek() {
            Some(byte) if !is_printable(byte) && !is_whitespace(byte) => {
                self.invalid_byte(self.pos)
            }
            _ => SexprError::InvalidToken { offset: start },
        }
    }

    fn take(&mut self, accept: fn(u8) -> bool) -> String {
        let start = self.pos;
        while self.peek().is_some_and(accept) {
            self.pos += 1;
        }
        // Accepted bytes are ASCII.
        self.input[start..self.pos]
            .iter()
            .map(|&byte| char::from(byte))
            .collect()
    }

    fn string(&mut self, start: usize) -> Result<Atom, SexprError> {
        self.pos = start + 1;
        let mut text = String::new();
        loop {
            let byte = self.peek().ok_or(SexprError::Unterminated)?;
            if byte == b'"' {
                if self.input.get(self.pos + 1) == Some(&b'"') {
                    text.push('"');
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                return Ok(Atom::String(text));
            }
            if !is_printable(byte) && !is_whitespace(byte) {
                return Err(self.invalid_byte(self.pos));
            }
            text.push(char::from(byte));
            self.pos += 1;
        }
    }

    fn quoted(&mut self, start: usize) -> Result<Atom, SexprError> {
        self.pos = start + 1;
        let mut text = String::new();
        loop {
            let byte = self.peek().ok_or(SexprError::Unterminated)?;
            if byte == b'|' {
                self.pos += 1;
                return Ok(Atom::Symbol(text));
            }
            if byte == b'\\' || (!is_printable(byte) && !is_whitespace(byte)) {
                return Err(self.invalid_byte(self.pos));
            }
            text.push(char::from(byte));
            self.pos += 1;
        }
    }

    fn radix(&mut self, start: usize) -> Result<Atom, SexprError> {
        let (hex, digit): (bool, fn(u8) -> bool) = match self.input.get(start + 1) {
            Some(b'x') => (true, |byte: u8| byte.is_ascii_hexdigit()),
            Some(b'b') => (false, |byte: u8| byte == b'0' || byte == b'1'),
            _ => return Err(SexprError::InvalidToken { offset: start }),
        };
        self.pos = start + 2;
        let digits = self.take(digit);
        if digits.is_empty() {
            return Err(self.after_atom_error(start));
        }
        Ok(if hex {
            Atom::Hex(digits)
        } else {
            Atom::Binary(digits)
        })
    }

    fn number(&mut self, start: usize) -> Result<Atom, SexprError> {
        let integer = self.take(|byte| byte.is_ascii_digit());
        if integer.len() > 1 && integer.starts_with('0') {
            return Err(SexprError::InvalidToken { offset: start });
        }
        if self.peek() != Some(b'.') {
            return Ok(Atom::Numeral(integer));
        }
        self.pos += 1;
        let fraction = self.take(|byte| byte.is_ascii_digit());
        if fraction.is_empty() {
            return Err(self.after_atom_error(start));
        }
        Ok(Atom::Decimal(format!("{integer}.{fraction}")))
    }
}

/// Builds data from tokens with an explicit stack.
struct Builder {
    limits: SexprLimits,
    stack: Vec<Vec<Sexpr>>,
    nodes: usize,
    done: Vec<Sexpr>,
}

impl Builder {
    fn new(limits: SexprLimits) -> Self {
        Self {
            limits,
            stack: Vec::new(),
            nodes: 0,
            done: Vec::new(),
        }
    }

    fn push(&mut self, offset: usize, token: Token) -> Result<(), SexprError> {
        if let Token::Close = token {
            // A close paren ends a list node; it is not a node of its own.
            let items = self.stack.pop().ok_or(SexprError::Unbalanced { offset })?;
            self.attach(Sexpr::List(items));
            return Ok(());
        }
        if self.stack.is_empty() {
            // Node limits apply per top-level datum.
            self.nodes = 0;
        }
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes {
            return Err(SexprError::TooManyNodes {
                limit: self.limits.max_nodes,
            });
        }
        match token {
            Token::Open => {
                if self.stack.len() >= self.limits.max_depth {
                    return Err(SexprError::TooDeep {
                        limit: self.limits.max_depth,
                    });
                }
                self.stack.push(Vec::new());
            }
            Token::Atom(atom) => self.attach(Sexpr::Atom(atom)),
            Token::Close => {}
        }
        Ok(())
    }

    fn attach(&mut self, datum: Sexpr) {
        match self.stack.last_mut() {
            Some(list) => list.push(datum),
            None => self.done.push(datum),
        }
    }

    fn finish(self) -> Result<Vec<Sexpr>, SexprError> {
        if self.stack.is_empty() {
            Ok(self.done)
        } else {
            Err(SexprError::Unterminated)
        }
    }
}

/// Parses exactly one datum, optionally surrounded by whitespace and comments.
pub fn parse(input: &[u8], limits: &SexprLimits) -> Result<Sexpr, SexprError> {
    if input.len() > limits.max_bytes {
        return Err(SexprError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    let mut lexer = Lexer::new(input);
    let mut builder = Builder::new(*limits);
    while let Some((offset, token)) = lexer.next_token()? {
        if !builder.done.is_empty() {
            return Err(SexprError::Trailing { offset });
        }
        builder.push(offset, token)?;
    }
    builder.finish()?.pop().ok_or(SexprError::Empty)
}

/// Parses a sequence of data; node limits apply to each datum.
pub fn parse_all(input: &[u8], limits: &SexprLimits) -> Result<Vec<Sexpr>, SexprError> {
    if input.len() > limits.max_bytes {
        return Err(SexprError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    let mut lexer = Lexer::new(input);
    let mut builder = Builder::new(*limits);
    while let Some((offset, token)) = lexer.next_token()? {
        builder.push(offset, token)?;
    }
    builder.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Atom,
    Str,
    StrQuote,
    Quoted,
    Comment,
}

/// Frames a byte stream into data.
///
/// [`Reader::feed`] appends bytes; [`Reader::next`] returns the next complete
/// datum, or `None` until more bytes arrive. A top-level bare atom (such as
/// `sat`) is complete once the byte after it arrives; solvers end every
/// response with a newline. After the first error the reader keeps returning
/// it.
#[derive(Debug, Clone)]
pub struct Reader {
    limits: SexprLimits,
    buf: Vec<u8>,
    /// First byte not yet consumed.
    start: usize,
    /// Next byte to frame.
    pos: usize,
    /// Start of the datum being framed.
    datum: Option<usize>,
    depth: usize,
    mode: Mode,
    failed: Option<SexprError>,
}

impl Reader {
    pub fn new(limits: SexprLimits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
            start: 0,
            pos: 0,
            datum: None,
            depth: 0,
            mode: Mode::Normal,
            failed: None,
        }
    }

    /// Bytes held that are not yet returned as data.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.start
    }

    /// Appends bytes. Fails when the pending bytes would exceed
    /// `max_bytes`.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), SexprError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.pending().saturating_add(bytes.len()) > self.limits.max_bytes {
            return Err(self.fail(SexprError::TooLarge {
                limit: self.limits.max_bytes,
            }));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The next complete datum, if one has arrived.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Sexpr>, SexprError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let framed = match self.frame() {
            Ok(framed) => framed,
            Err(error) => return Err(self.fail(error)),
        };
        let Some((begin, end)) = framed else {
            self.compact();
            return Ok(None);
        };
        let parsed = parse(&self.buf[begin..end], &self.limits);
        self.compact();
        parsed.map(Some).map_err(|error| self.fail(error))
    }

    fn fail(&mut self, error: SexprError) -> SexprError {
        self.failed = Some(error.clone());
        error
    }

    fn open(&mut self, at: usize) {
        if self.depth == 0 && self.datum.is_none() {
            self.datum = Some(at);
        }
    }

    fn complete(&mut self, end: usize) -> (usize, usize) {
        let begin = self.datum.take().unwrap_or(end);
        self.start = end;
        (begin, end)
    }

    fn frame(&mut self) -> Result<Option<(usize, usize)>, SexprError> {
        while let Some(&byte) = self.buf.get(self.pos) {
            let at = self.pos;
            match self.mode {
                Mode::Comment => {
                    if byte == b'\n' || byte == b'\r' {
                        self.mode = Mode::Normal;
                    }
                    self.pos += 1;
                }
                Mode::Str => {
                    if byte == b'"' {
                        self.mode = Mode::StrQuote;
                    }
                    self.pos += 1;
                }
                Mode::StrQuote => {
                    if byte == b'"' {
                        self.mode = Mode::Str;
                        self.pos += 1;
                    } else {
                        // The string ended at the previous byte; frame this
                        // byte again in normal mode.
                        self.mode = Mode::Normal;
                        if self.depth == 0 {
                            return Ok(Some(self.complete(at)));
                        }
                    }
                }
                Mode::Quoted => {
                    self.pos += 1;
                    if byte == b'|' {
                        self.mode = Mode::Normal;
                        if self.depth == 0 {
                            return Ok(Some(self.complete(at + 1)));
                        }
                    }
                }
                Mode::Atom => {
                    if is_atom_char(byte) {
                        self.pos += 1;
                    } else {
                        self.mode = Mode::Normal;
                        if self.depth == 0 {
                            return Ok(Some(self.complete(at)));
                        }
                    }
                }
                Mode::Normal => {
                    self.pos += 1;
                    match byte {
                        b' ' | b'\t' | b'\r' | b'\n' => {}
                        b';' => self.mode = Mode::Comment,
                        b'(' => {
                            self.open(at);
                            self.depth += 1;
                            if self.depth > self.limits.max_depth {
                                return Err(SexprError::TooDeep {
                                    limit: self.limits.max_depth,
                                });
                            }
                        }
                        b')' => {
                            if self.depth == 0 {
                                return Err(SexprError::Unbalanced {
                                    offset: self.offset(at),
                                });
                            }
                            self.depth -= 1;
                            if self.depth == 0 {
                                return Ok(Some(self.complete(at + 1)));
                            }
                        }
                        b'"' => {
                            self.open(at);
                            self.mode = Mode::Str;
                        }
                        b'|' => {
                            self.open(at);
                            self.mode = Mode::Quoted;
                        }
                        _ => {
                            self.open(at);
                            self.mode = Mode::Atom;
                        }
                    }
                }
            }
        }
        if self.datum.is_none() {
            // Only whitespace or comments since the last datum.
            self.start = self.pos;
        }
        Ok(None)
    }

    /// Offset relative to the start of the pending bytes.
    fn offset(&self, at: usize) -> usize {
        at - self.start
    }

    fn compact(&mut self) {
        let drop_all = self.start == self.buf.len();
        let worthwhile = self.start >= 64 << 10 && self.start * 2 >= self.buf.len();
        if self.start == 0 || !(drop_all || worthwhile) {
            return;
        }
        self.buf.drain(..self.start);
        self.pos -= self.start;
        if let Some(datum) = &mut self.datum {
            *datum -= self.start;
        }
        self.start = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sym::SplitMix64;

    fn sym(name: &str) -> Sexpr {
        Sexpr::Atom(Atom::Symbol(name.to_owned()))
    }

    fn list(items: Vec<Sexpr>) -> Sexpr {
        Sexpr::List(items)
    }

    fn one(text: &str) -> Result<Sexpr, SexprError> {
        parse(text.as_bytes(), &SexprLimits::default())
    }

    fn stream(input: &[u8], chunk: usize, limits: SexprLimits) -> Result<Vec<Sexpr>, SexprError> {
        let mut reader = Reader::new(limits);
        let mut data = Vec::new();
        for piece in input.chunks(chunk.max(1)) {
            reader.feed(piece)?;
            while let Some(datum) = reader.next()? {
                data.push(datum);
            }
        }
        Ok(data)
    }

    #[test]
    fn every_atom_kind_is_decoded() {
        let parsed = one(
            "(sat 0 42 3.25 #x0aF #b0110 \"say \"\"hi\"\"\" |a b| :version a.b-c? ; comment\n x)",
        )
        .unwrap();
        assert_eq!(
            parsed,
            list(vec![
                sym("sat"),
                Sexpr::Atom(Atom::Numeral("0".into())),
                Sexpr::Atom(Atom::Numeral("42".into())),
                Sexpr::Atom(Atom::Decimal("3.25".into())),
                Sexpr::Atom(Atom::Hex("0aF".into())),
                Sexpr::Atom(Atom::Binary("0110".into())),
                Sexpr::Atom(Atom::String("say \"hi\"".into())),
                sym("a b"),
                Sexpr::Atom(Atom::Keyword("version".into())),
                sym("a.b-c?"),
                sym("x"),
            ])
        );
        assert_eq!(
            parsed.summary(200),
            "(sat 0 42 3.25 #x0aF #b0110 \"say \"\"hi\"\"\" |a b| :version a.b-c? x)"
        );
        assert_eq!(parsed.summary(8), "(sat 0 4...");
        assert_eq!(one("  sat\r\n").unwrap(), sym("sat"));
        assert_eq!(one("||").unwrap(), sym(""));
        assert_eq!(one("()").unwrap(), list(Vec::new()));
    }

    #[test]
    fn malformed_input_is_rejected_with_its_position() {
        let cases: [(&str, SexprError); 19] = [
            ("", SexprError::Empty),
            ("  ; only a comment", SexprError::Empty),
            (")", SexprError::Unbalanced { offset: 0 }),
            ("(a))", SexprError::Trailing { offset: 3 }),
            ("a b", SexprError::Trailing { offset: 2 }),
            ("(a", SexprError::Unterminated),
            ("\"abc", SexprError::Unterminated),
            ("|abc", SexprError::Unterminated),
            ("012", SexprError::InvalidToken { offset: 0 }),
            ("12abc", SexprError::InvalidToken { offset: 0 }),
            ("1.", SexprError::InvalidToken { offset: 0 }),
            ("#y1", SexprError::InvalidToken { offset: 0 }),
            ("#x", SexprError::InvalidToken { offset: 0 }),
            ("#x1g", SexprError::InvalidToken { offset: 0 }),
            (":", SexprError::InvalidToken { offset: 0 }),
            ("a#", SexprError::InvalidToken { offset: 0 }),
            (
                "|a\\b|",
                SexprError::InvalidByte {
                    offset: 2,
                    byte: b'\\',
                },
            ),
            (
                "\u{7f}",
                SexprError::InvalidByte {
                    offset: 0,
                    byte: 0x7f,
                },
            ),
            ("(a\x00)", SexprError::InvalidByte { offset: 2, byte: 0 }),
        ];
        for (text, expected) in cases {
            assert_eq!(one(text), Err(expected), "{text:?}");
        }
        assert_eq!(
            parse(&[b'"', 0xff, b'"'], &SexprLimits::default()),
            Err(SexprError::InvalidByte {
                offset: 1,
                byte: 0xff
            })
        );
        assert_eq!(
            one("; caf\u{e9}\nx"),
            Err(SexprError::InvalidByte {
                offset: 5,
                byte: 0xc3
            })
        );
    }

    #[test]
    fn depth_limit_is_exact_for_parse_and_stream() {
        let nested = |depth: usize| format!("{}x{}\n", "(".repeat(depth), ")".repeat(depth));
        let limits = SexprLimits::default();
        assert!(one(&nested(DEFAULT_MAX_DEPTH)).is_ok());
        assert_eq!(
            one(&nested(DEFAULT_MAX_DEPTH + 1)),
            Err(SexprError::TooDeep {
                limit: DEFAULT_MAX_DEPTH
            })
        );
        assert_eq!(
            stream(nested(DEFAULT_MAX_DEPTH).as_bytes(), 7, limits)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            stream(nested(DEFAULT_MAX_DEPTH + 1).as_bytes(), 7, limits),
            Err(SexprError::TooDeep {
                limit: DEFAULT_MAX_DEPTH
            })
        );

        // A deep stream is refused at depth 65, long before its byte cap.
        let mut reader = Reader::new(limits);
        reader.feed(&[b'('; 1 << 16]).unwrap();
        assert_eq!(
            reader.next(),
            Err(SexprError::TooDeep {
                limit: DEFAULT_MAX_DEPTH
            })
        );
        assert_eq!(
            reader.feed(b")"),
            Err(SexprError::TooDeep {
                limit: DEFAULT_MAX_DEPTH
            })
        );
    }

    #[test]
    fn byte_and_node_limits_are_exact() {
        let limits = SexprLimits {
            max_depth: 4,
            max_bytes: 16,
            max_nodes: 5,
        };
        // 16 bytes, 5 nodes: the list and four atoms.
        assert_eq!(
            parse(b"(aaaa bbb cc dd)", &limits).unwrap(),
            list(vec![sym("aaaa"), sym("bbb"), sym("cc"), sym("dd")])
        );
        assert_eq!(
            parse(b"(aaaa bbb cc dd) ", &limits),
            Err(SexprError::TooLarge { limit: 16 })
        );
        assert_eq!(
            parse(b"(a b c d e)", &limits),
            Err(SexprError::TooManyNodes { limit: 5 })
        );
        assert_eq!(
            parse(b"((((a))))", &limits),
            Ok(list(vec![list(vec![list(vec![list(vec![sym("a")])])])]))
        );
        assert_eq!(
            parse(b"(((((a)))))", &limits),
            Err(SexprError::TooDeep { limit: 4 })
        );
        // Node limits are per datum in a sequence.
        assert_eq!(
            parse_all(
                b"(a b c d) (a b c d)",
                &SexprLimits {
                    max_bytes: 64,
                    ..limits
                }
            )
            .unwrap()
            .len(),
            2
        );

        // The reader counts pending bytes, not bytes already returned.
        let mut reader = Reader::new(limits);
        for _ in 0..100 {
            reader.feed(b"(aaaa bbb cc)\n").unwrap();
            assert_eq!(
                reader.next().unwrap(),
                Some(list(vec![sym("aaaa"), sym("bbb"), sym("cc")]))
            );
            assert_eq!(reader.next().unwrap(), None);
        }
        reader.feed(b"(aaaaaaaa bbbbbb").unwrap();
        assert_eq!(reader.next().unwrap(), None);
        assert_eq!(reader.pending(), 16);
        assert_eq!(reader.feed(b")"), Err(SexprError::TooLarge { limit: 16 }));
        assert_eq!(reader.next(), Err(SexprError::TooLarge { limit: 16 }));
    }

    #[test]
    fn framing_does_not_depend_on_chunk_boundaries() {
        let input = b"sat\n(:version \"4.13\"\"x\")\n|a b| \"s1\" ; note (\n\
                      ((x #x2a) (y (_ bv3 8))) unknown\r\n\"\"\"\"\n";
        let expected = parse_all(input, &SexprLimits::default()).unwrap();
        assert_eq!(expected.len(), 7);
        for chunk in 1..=input.len() {
            assert_eq!(
                stream(input, chunk, SexprLimits::default()).unwrap(),
                expected,
                "chunk {chunk}"
            );
        }
        // A top-level atom waits for the byte that ends it.
        let mut reader = Reader::new(SexprLimits::default());
        reader.feed(b"unsa").unwrap();
        assert_eq!(reader.next().unwrap(), None);
        reader.feed(b"t").unwrap();
        assert_eq!(reader.next().unwrap(), None);
        reader.feed(b"\n").unwrap();
        assert_eq!(reader.next().unwrap(), Some(sym("unsat")));
        // A string at the top level waits to see whether "" follows.
        reader.feed(b"\"s2\"").unwrap();
        assert_eq!(reader.next().unwrap(), None);
        reader.feed(b"\n").unwrap();
        assert_eq!(
            reader.next().unwrap(),
            Some(Sexpr::Atom(Atom::String("s2".into())))
        );
        assert_eq!(reader.pending(), 1);
    }

    #[test]
    fn mutated_responses_never_panic_and_stream_like_parse_all() {
        let corpus: [&[u8]; 4] = [
            b"((|v0| #x2a) (|v1| (_ bv7 8)) (b true))\n",
            b"(:version \"4.13.4\")\n(:name \"Z3\")\ns1\n",
            b"(error \"line 3 column 9: unknown constant x\")\nunsat\n",
            b"(:reason-unknown \"(incomplete quantifiers)\")\n\"s9\"\n",
        ];
        let limits = SexprLimits {
            max_depth: 8,
            max_bytes: 256,
            max_nodes: 32,
        };
        let mut random = SplitMix64::new(0x5EED_0000_0000_0002);
        let mut accepted = 0;
        for round in 0..2_048 {
            let mut input = corpus[round % corpus.len()].to_vec();
            for _ in 0..=random.below(4) {
                let at = random.below(input.len() as u64) as usize;
                match random.below(3) {
                    0 => input[at] = random.next_u64() as u8,
                    1 => {
                        let bytes = b"()\"|;#: \n\x00\xff";
                        input.insert(at, bytes[random.below(bytes.len() as u64) as usize]);
                    }
                    _ => {
                        input.remove(at);
                    }
                }
            }
            input.push(b'\n');
            let whole = parse_all(&input, &limits);
            let chunk = 1 + random.below(9) as usize;
            let streamed = stream(&input, chunk, limits);
            if let Ok(data) = &whole {
                accepted += 1;
                assert_eq!(
                    streamed.as_ref(),
                    Ok(data),
                    "{:?}",
                    String::from_utf8_lossy(&input)
                );
            }
            for datum in streamed.iter().flatten() {
                let _ = datum.summary(64);
            }
        }
        assert!(accepted > 100, "only {accepted} mutated inputs parsed");
    }
}
