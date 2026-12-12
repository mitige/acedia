#![forbid(unsafe_code)]
//! the constrained hook language: a small, deterministic script interpreted
//! by a tree-walking virtual machine. it has no access to files, the network,
//! the clock, randomness or the process: a hook sees one request and one
//! response and nothing else. every step, allocation, call and second is
//! counted, and a hook that crosses a limit fails as a whole.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// steps one invocation may take.
pub const MAX_STEPS: u64 = 100_000;
/// bytes one invocation may allocate.
pub const MAX_MEMORY: usize = 4 << 20;
/// call depth of one invocation.
pub const MAX_DEPTH: usize = 32;
/// wall-clock time of one invocation.
pub const HOOK_TIMEOUT: Duration = Duration::from_millis(25);
/// longest regular expression.
pub const MAX_PATTERN: usize = 1 << 10;
/// longest body a hook may read or write.
pub const MAX_BODY: usize = 1 << 20;

/// headers a hook can never write.
pub const FORBIDDEN_HEADERS: [&str; 9] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "expect",
    "upgrade",
];
/// headers that describe a body and are dropped when the body changes.
const BODY_DEPENDENT_HEADERS: [&str; 4] =
    ["content-length", "etag", "content-md5", "content-encoding"];

/// a failed invocation. the class is the recorded reason; the detail explains
/// it and is shown to the operator only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub class: &'static str,
    pub detail: String,
}

impl Fault {
    fn new(class: &'static str, detail: impl Into<String>) -> Self {
        Self {
            class,
            detail: detail.into(),
        }
    }
}

pub const HOOK_ERROR: &str = "hook_error";

/// one side of the exchange as a hook sees it. in the response phase the
/// request is the one sent to the target and is read-only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub raw_query: String,
    pub headers: Vec<(String, String)>,
    pub status: u16,
    pub body: Vec<u8>,
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

impl Value {
    /// bytes this value occupies; the interpreter charges them to the hook.
    fn weight(&self) -> usize {
        match self {
            Value::Nil | Value::Bool(_) => 0,
            Value::Int(_) | Value::Float(_) => 8,
            Value::Str(text) => text.len() + 24,
            Value::Bytes(bytes) => bytes.len() + 24,
            Value::List(items) => 24 + items.iter().map(|item| 16 + item.weight()).sum::<usize>(),
            Value::Map(items) => {
                24 + items
                    .iter()
                    .map(|(key, item)| key.len() + 16 + item.weight())
                    .sum::<usize>()
            }
        }
    }

    fn truth(&self) -> bool {
        match self {
            Value::Nil => false,
            Value::Bool(flag) => *flag,
            Value::Int(number) => *number != 0,
            Value::Float(number) => *number != 0.0,
            Value::Str(text) => !text.is_empty(),
            Value::Bytes(bytes) => !bytes.is_empty(),
            Value::List(items) => !items.is_empty(),
            Value::Map(items) => !items.is_empty(),
        }
    }

    fn text(&self) -> String {
        match self {
            Value::Str(text) => text.clone(),
            Value::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Value::Int(number) => number.to_string(),
            Value::Float(number) => format!("{number}"),
            Value::Bool(flag) => flag.to_string(),
            Value::Nil => String::new(),
            Value::List(_) | Value::Map(_) => String::new(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Value::Bytes(bytes) => bytes.clone(),
            Value::Str(text) => text.as_bytes().to_vec(),
            Value::Int(number) => number.to_string().into_bytes(),
            other => other.text().into_bytes(),
        }
    }
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Nil => "nil",
        Value::Bool(_) => "a bool",
        Value::Int(_) => "an integer",
        Value::Float(_) => "a number",
        Value::Str(_) => "a string",
        Value::Bytes(_) => "bytes",
        Value::List(_) => "a list",
        Value::Map(_) => "a map",
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Nil,
    Ident(String),
    Not(Box<Expr>),
    Negate(Box<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    /// `object.name(arguments)`: a package function or a method of a message.
    Method(String, String, Vec<Expr>),
    Field(String, String),
    Index(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug)]
enum Target {
    Var(String),
    Field(String, String),
    Index(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug)]
enum Stmt {
    Let(String, Expr),
    Assign(Target, Expr),
    /// `+=` and `-=`.
    Update(Target, &'static str, Expr),
    Eval(Expr),
    If(Vec<(Expr, Vec<Stmt>)>, Vec<Stmt>),
    For(Option<Expr>, Vec<Stmt>),
    Return(Option<Expr>),
    Break,
    Continue,
}

#[derive(Clone, Debug)]
struct Function {
    parameters: Vec<String>,
    body: Vec<Stmt>,
}

/// a parsed and checked hook source.
#[derive(Clone, Debug)]
pub struct Program {
    constants: BTreeMap<String, Value>,
    functions: BTreeMap<String, Function>,
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Nil,
    Punct(&'static str),
    End,
}

const KEYWORDS: [(&str, &str); 9] = [
    ("fn", "fn"),
    ("let", "let"),
    ("const", "const"),
    ("if", "if"),
    ("else", "else"),
    ("for", "for"),
    ("return", "return"),
    ("break", "break"),
    ("continue", "continue"),
];

fn line_of(source: &str, offset: usize) -> usize {
    source[..offset.min(source.len())].matches('\n').count() + 1
}

fn lex(source: &str) -> Result<Vec<(Token, usize)>, Fault> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    let mut rest = source;
    while !rest.is_empty() {
        let lead = rest.chars().next().unwrap_or_default();
        if lead.is_whitespace() {
            offset += lead.len_utf8();
            rest = &rest[lead.len_utf8()..];
            continue;
        }
        if rest.starts_with("//") {
            let end = rest.find('\n').unwrap_or(rest.len());
            offset += end;
            rest = &rest[end..];
            continue;
        }
        let start = offset;
        let line = line_of(source, start);
        if lead.is_ascii_alphabetic() || lead == '_' {
            let end = rest
                .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .unwrap_or(rest.len());
            let word = &rest[..end];
            let token = match word {
                "true" => Token::Bool(true),
                "false" => Token::Bool(false),
                "nil" => Token::Nil,
                other => KEYWORDS
                    .iter()
                    .find(|(keyword, _)| *keyword == other)
                    .map(|(_, punct)| Token::Punct(punct))
                    .unwrap_or_else(|| Token::Ident(other.to_owned())),
            };
            tokens.push((token, start));
            offset += end;
            rest = &rest[end..];
            continue;
        }
        if lead.is_ascii_digit() {
            let end = rest
                .find(|character: char| !(character.is_ascii_digit() || character == '.'))
                .unwrap_or(rest.len());
            let number = &rest[..end];
            let token =
                if number.contains('.') {
                    number.parse::<f64>().map(Token::Float).map_err(|_| {
                        Fault::new(HOOK_ERROR, format!("line {line}: malformed number"))
                    })?
                } else {
                    number.parse::<i64>().map(Token::Int).map_err(|_| {
                        Fault::new(HOOK_ERROR, format!("line {line}: malformed number"))
                    })?
                };
            tokens.push((token, start));
            offset += end;
            rest = &rest[end..];
            continue;
        }
        if lead == '"' {
            let mut text = String::new();
            let mut cursor = 1;
            let mut closed = false;
            while cursor < rest.len() {
                let character = rest[cursor..].chars().next().unwrap_or_default();
                if character == '"' {
                    closed = true;
                    cursor += 1;
                    break;
                }
                if character == '\\' {
                    let escaped = rest[cursor + 1..].chars().next().unwrap_or_default();
                    text.push(match escaped {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        other => other,
                    });
                    cursor += 1 + escaped.len_utf8();
                    continue;
                }
                text.push(character);
                cursor += character.len_utf8();
            }
            if !closed {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("line {line}: unterminated string"),
                ));
            }
            tokens.push((Token::Str(text), start));
            offset += cursor;
            rest = &rest[cursor..];
            continue;
        }
        const TWO: [&str; 8] = ["==", "!=", "<=", ">=", "&&", "||", "+=", "-="];
        if let Some(operator) = TWO.iter().find(|operator| rest.starts_with(**operator)) {
            tokens.push((Token::Punct(operator), start));
            offset += 2;
            rest = &rest[2..];
            continue;
        }
        const ONE: [&str; 18] = [
            "(", ")", "{", "}", "[", "]", ",", ";", ".", "=", "+", "-", "*", "/", "%", "<", ">",
            "!",
        ];
        if let Some(operator) = ONE.iter().find(|operator| rest.starts_with(**operator)) {
            tokens.push((Token::Punct(operator), start));
            offset += 1;
            rest = &rest[1..];
            continue;
        }
        return Err(Fault::new(
            HOOK_ERROR,
            format!("line {line}: unsupported character or syntax"),
        ));
    }
    tokens.push((Token::End, offset));
    Ok(tokens)
}

struct Parser {
    source: String,
    tokens: Vec<(Token, usize)>,
    cursor: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.cursor].0
    }

    fn at(&self, punct: &str) -> bool {
        matches!(self.peek(), Token::Punct(found) if *found == punct)
    }

    fn line(&self) -> usize {
        line_of(&self.source, self.tokens[self.cursor].1)
    }

    fn eat(&mut self, punct: &str) -> Result<(), Fault> {
        if self.at(punct) {
            self.cursor += 1;
            Ok(())
        } else {
            Err(Fault::new(
                HOOK_ERROR,
                format!("line {}: expected {punct}", self.line()),
            ))
        }
    }

    fn ident(&mut self) -> Result<String, Fault> {
        if let Token::Ident(name) = self.peek().clone() {
            self.cursor += 1;
            Ok(name)
        } else {
            Err(Fault::new(
                HOOK_ERROR,
                format!("line {}: expected a name", self.line()),
            ))
        }
    }

    fn program(source: &str) -> Result<Program, Fault> {
        let tokens = lex(source)?;
        let mut parser = Self {
            source: source.to_owned(),
            tokens,
            cursor: 0,
        };
        let mut constants = BTreeMap::new();
        let mut functions: BTreeMap<String, Function> = BTreeMap::new();
        while !matches!(parser.peek(), Token::End) {
            if parser.at("const") {
                parser.eat("const")?;
                let line = parser.line();
                let name = parser.ident()?;
                parser.eat("=")?;
                let expression = parser.expression()?;
                parser.eat(";")?;
                let value = match expression {
                    Expr::Int(number) => Value::Int(number),
                    Expr::Float(number) => Value::Float(number),
                    Expr::Str(text) => Value::Str(text),
                    Expr::Bool(flag) => Value::Bool(flag),
                    Expr::Nil => Value::Nil,
                    Expr::Negate(inner) => match *inner {
                        Expr::Int(number) => Value::Int(-number),
                        Expr::Float(number) => Value::Float(-number),
                        _ => {
                            return Err(Fault::new(
                                HOOK_ERROR,
                                format!("line {line}: a constant holds a literal"),
                            ));
                        }
                    },
                    _ => {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            format!("line {line}: a constant holds a literal"),
                        ));
                    }
                };
                if constants.contains_key(&name) || functions.contains_key(&name) {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        format!("line {line}: {name} is declared twice"),
                    ));
                }
                constants.insert(name, value);
                continue;
            }
            parser.eat("fn")?;
            let line = parser.line();
            let name = parser.ident()?;
            if constants.contains_key(&name) || functions.contains_key(&name) {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("line {line}: {name} is declared twice"),
                ));
            }
            parser.eat("(")?;
            let mut parameters = Vec::new();
            if !parser.at(")") {
                loop {
                    let parameter = parser.ident()?;
                    if parameters.contains(&parameter) {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            format!("line {line}: parameter {parameter} is declared twice"),
                        ));
                    }
                    parameters.push(parameter);
                    if parser.at(",") {
                        parser.eat(",")?;
                    } else {
                        break;
                    }
                }
            }
            parser.eat(")")?;
            parser.eat("{")?;
            let body = parser.block()?;
            functions.insert(name.clone(), Function { parameters, body });
        }
        Ok(Program {
            constants,
            functions,
        })
    }

    fn block(&mut self) -> Result<Vec<Stmt>, Fault> {
        let mut statements = Vec::new();
        while !self.at("}") {
            if matches!(self.peek(), Token::End) {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("line {}: expected }}", self.line()),
                ));
            }
            statements.push(self.statement()?);
        }
        self.eat("}")?;
        Ok(statements)
    }

    fn statement(&mut self) -> Result<Stmt, Fault> {
        if self.at("let") {
            self.eat("let")?;
            let name = self.ident()?;
            self.eat("=")?;
            let value = self.expression()?;
            self.eat(";")?;
            return Ok(Stmt::Let(name, value));
        }
        if self.at("return") {
            self.eat("return")?;
            if self.at(";") {
                self.eat(";")?;
                return Ok(Stmt::Return(None));
            }
            let value = self.expression()?;
            self.eat(";")?;
            return Ok(Stmt::Return(Some(value)));
        }
        if self.at("break") {
            self.eat("break")?;
            self.eat(";")?;
            return Ok(Stmt::Break);
        }
        if self.at("continue") {
            self.eat("continue")?;
            self.eat(";")?;
            return Ok(Stmt::Continue);
        }
        if self.at("if") {
            let mut branches = Vec::new();
            let mut otherwise = Vec::new();
            self.eat("if")?;
            let condition = self.expression()?;
            self.eat("{")?;
            branches.push((condition, self.block()?));
            while self.at("else") {
                self.eat("else")?;
                if self.at("if") {
                    self.eat("if")?;
                    let condition = self.expression()?;
                    self.eat("{")?;
                    branches.push((condition, self.block()?));
                } else {
                    self.eat("{")?;
                    otherwise = self.block()?;
                    break;
                }
            }
            return Ok(Stmt::If(branches, otherwise));
        }
        if self.at("for") {
            self.eat("for")?;
            let condition = if self.at("{") {
                None
            } else {
                Some(self.expression()?)
            };
            self.eat("{")?;
            let body = self.block()?;
            return Ok(Stmt::For(condition, body));
        }
        let line = self.line();
        let expression = self.expression()?;
        if self.at("=") || self.at("+=") || self.at("-=") {
            let operator = match self.peek() {
                Token::Punct(found) => *found,
                _ => unreachable!("checked above"),
            };
            self.cursor += 1;
            let target = Self::target(&expression, line)?;
            let value = self.expression()?;
            self.eat(";")?;
            return Ok(match operator {
                "=" => Stmt::Assign(target, value),
                other => Stmt::Update(target, other, value),
            });
        }
        self.eat(";")?;
        Ok(Stmt::Eval(expression))
    }

    /// an expression that is written to: a name, a field or an index.
    fn target(expression: &Expr, line: usize) -> Result<Target, Fault> {
        match expression {
            Expr::Ident(name) => Ok(Target::Var(name.clone())),
            Expr::Field(object, name) => Ok(Target::Field(object.clone(), name.clone())),
            Expr::Index(object, index) => Ok(Target::Index(object.clone(), index.clone())),
            _ => Err(Fault::new(
                HOOK_ERROR,
                format!("line {line}: nothing can be assigned to this expression"),
            )),
        }
    }

    fn expression(&mut self) -> Result<Expr, Fault> {
        self.binary(0)
    }

    /// a pratt parser over the precedence table.
    fn binary(&mut self, floor: usize) -> Result<Expr, Fault> {
        let mut left = self.unary()?;
        loop {
            let operator: &'static str = match self.peek() {
                Token::Punct(
                    found @ ("||" | "&&" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "+" | "-" | "*"
                    | "/" | "%"),
                ) => found,
                _ => break,
            };
            let precedence = match operator {
                "||" => 1,
                "&&" => 2,
                "==" | "!=" => 3,
                "<" | "<=" | ">" | ">=" => 4,
                "+" | "-" => 5,
                _ => 6,
            };
            if precedence < floor {
                break;
            }
            self.cursor += 1;
            let right = self.binary(precedence + 1)?;
            left = Expr::Binary(operator, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, Fault> {
        if self.at("!") {
            self.eat("!")?;
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.at("-") {
            self.eat("-")?;
            return Ok(Expr::Negate(Box::new(self.unary()?)));
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<Expr, Fault> {
        let mut expression = self.primary()?;
        loop {
            if self.at(".") {
                let line = self.line();
                self.eat(".")?;
                let name = self.ident()?;
                let object = match &expression {
                    Expr::Ident(object) => object.clone(),
                    _ => {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            format!("line {line}: a field or method belongs to a name"),
                        ));
                    }
                };
                expression = if self.at("(") {
                    self.eat("(")?;
                    Expr::Method(object, name, self.arguments()?)
                } else {
                    Expr::Field(object, name)
                };
            } else if self.at("[") {
                self.eat("[")?;
                let index = self.expression()?;
                self.eat("]")?;
                expression = Expr::Index(Box::new(expression), Box::new(index));
            } else {
                break;
            }
        }
        Ok(expression)
    }

    fn arguments(&mut self) -> Result<Vec<Expr>, Fault> {
        let mut arguments = Vec::new();
        if self.at(")") {
            self.eat(")")?;
            return Ok(arguments);
        }
        loop {
            arguments.push(self.expression()?);
            if self.at(",") {
                self.eat(",")?;
            } else {
                break;
            }
        }
        self.eat(")")?;
        Ok(arguments)
    }

    fn primary(&mut self) -> Result<Expr, Fault> {
        let line = self.line();
        let expression = match self.peek().clone() {
            Token::Int(number) => {
                self.cursor += 1;
                Expr::Int(number)
            }
            Token::Float(number) => {
                self.cursor += 1;
                Expr::Float(number)
            }
            Token::Str(text) => {
                self.cursor += 1;
                Expr::Str(text)
            }
            Token::Bool(flag) => {
                self.cursor += 1;
                Expr::Bool(flag)
            }
            Token::Nil => {
                self.cursor += 1;
                Expr::Nil
            }
            Token::Ident(name) => {
                self.cursor += 1;
                if self.at("(") {
                    self.eat("(")?;
                    Expr::Call(name, self.arguments()?)
                } else {
                    Expr::Ident(name)
                }
            }
            Token::Punct("(") => {
                self.eat("(")?;
                let inner = self.expression()?;
                self.eat(")")?;
                inner
            }
            _ => {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("line {line}: expected an expression"),
                ));
            }
        };
        Ok(expression)
    }
}

/// every virtual package with the arity of each function.
fn stdlib() -> &'static BTreeMap<&'static str, BTreeMap<&'static str, usize>> {
    static TABLE: std::sync::OnceLock<BTreeMap<&'static str, BTreeMap<&'static str, usize>>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(build)
}

fn build() -> BTreeMap<&'static str, BTreeMap<&'static str, usize>> {
    [
        (
            "strings",
            &[
                ("Contains", 2),
                ("HasPrefix", 2),
                ("HasSuffix", 2),
                ("Index", 2),
                ("TrimPrefix", 2),
                ("TrimSuffix", 2),
                ("ToLower", 1),
                ("ToUpper", 1),
                ("TrimSpace", 1),
                ("ReplaceAll", 3),
                ("Split", 2),
                ("Join", 2),
                ("Repeat", 2),
            ][..],
        ),
        (
            "bytes",
            &[
                ("Contains", 2),
                ("HasPrefix", 2),
                ("HasSuffix", 2),
                ("Equal", 2),
                ("Index", 2),
                ("TrimSpace", 1),
                ("ToLower", 1),
                ("ToUpper", 1),
                ("ReplaceAll", 3),
                ("Repeat", 2),
            ][..],
        ),
        ("json", &[("Decode", 1), ("Marshal", 1)][..]),
        (
            "base64",
            &[
                ("EncodeToString", 1),
                ("DecodeString", 1),
                ("URLEncodeToString", 1),
                ("URLDecodeString", 1),
            ][..],
        ),
        ("hex", &[("EncodeToString", 1), ("DecodeString", 1)][..]),
        (
            "url",
            &[
                ("QueryEscape", 1),
                ("QueryUnescape", 1),
                ("ParseQuery", 1),
                ("EncodeQuery", 1),
            ][..],
        ),
        (
            "regexp",
            &[
                ("MatchString", 2),
                ("FindString", 2),
                ("ReplaceAllString", 3),
            ][..],
        ),
        ("sha256", &[("Sum256", 1), ("Sum256Hex", 1)][..]),
        ("hmac", &[("SHA256", 2), ("SHA256Hex", 2)][..]),
        (
            "strconv",
            &[
                ("Atoi", 1),
                ("Itoa", 1),
                ("ParseBool", 1),
                ("FormatBool", 1),
            ][..],
        ),
        ("error", &[("New", 1)][..]),
    ]
    .into_iter()
    .map(|(package, functions)| (package, functions.iter().copied().collect()))
    .collect()
}

/// the fields of the message objects and whether a hook may write them.
const FIELDS: [(&str, bool); 9] = [
    ("Scheme", false),
    ("Host", false),
    ("Port", false),
    ("Method", true),
    ("Path", true),
    ("RawQuery", true),
    ("Headers", true),
    ("Body", true),
    ("Status", true),
];
const METHODS: [&str; 4] = ["GetHeader", "SetHeader", "AddHeader", "DelHeader"];

/// parses and checks a hook source. the check names every unknown function,
/// field and method before a hook can be stored.
pub fn compile(source: &str, phase: crate::rewrite::Phase) -> Result<Program, Fault> {
    let program = Parser::program(source)?;
    let library = stdlib();
    let entry = match phase {
        crate::rewrite::Phase::Request => "OnRequest",
        crate::rewrite::Phase::Response => "OnResponse",
    };
    let function = program.functions.get(entry).ok_or_else(|| {
        Fault::new(
            HOOK_ERROR,
            format!(
                "the hook needs fn {entry}({})",
                if entry == "OnRequest" {
                    "req"
                } else {
                    "req, resp"
                }
            ),
        )
    })?;
    let expected = usize::from(entry == "OnResponse") + 1;
    if function.parameters.len() != expected {
        return Err(Fault::new(
            HOOK_ERROR,
            format!("fn {entry} takes {expected} parameters"),
        ));
    }
    let names = if expected == 2 {
        ["req", "resp"]
    } else {
        ["req", ""]
    };
    if function
        .parameters
        .iter()
        .enumerate()
        .any(|(index, name)| name != names[index])
    {
        return Err(Fault::new(
            HOOK_ERROR,
            format!(
                "the parameters of fn {entry} are named {}",
                names
                    .iter()
                    .filter(|name| !name.is_empty())
                    .map(|name| format!("{name}, "))
                    .collect::<String>()
                    .trim_end_matches(", ")
            ),
        ));
    }
    // a helper never shadows the messages.
    if let Some((name, _)) = program.functions.iter().find(|(name, function)| {
        name.as_str() != entry
            && function
                .parameters
                .iter()
                .any(|parameter| parameter == "req" || parameter == "resp")
    }) {
        return Err(Fault::new(
            HOOK_ERROR,
            format!("the parameters of fn {name} cannot be named req or resp"),
        ));
    }
    for (name, function) in &program.functions {
        check(&program, &library, name, &function.body)?;
    }
    Ok(program)
}

/// a static walk over statements: every call and method must exist with the
/// right arity, and a field or method must belong to a message.
fn check(
    program: &Program,
    library: &BTreeMap<&str, BTreeMap<&str, usize>>,
    function: &str,
    statements: &[Stmt],
) -> Result<(), Fault> {
    for statement in statements {
        match statement {
            Stmt::Let(_, value) | Stmt::Assign(_, value) | Stmt::Return(Some(value)) => {
                check_expr(program, library, function, value)?
            }
            Stmt::Update(_, _, value) | Stmt::Eval(value) => {
                check_expr(program, library, function, value)?
            }
            Stmt::If(branches, otherwise) => {
                for (condition, body) in branches {
                    check_expr(program, library, function, condition)?;
                    check(program, library, function, body)?;
                }
                check(program, library, function, otherwise)?;
            }
            Stmt::For(condition, body) => {
                if let Some(condition) = condition {
                    check_expr(program, library, function, condition)?;
                }
                check(program, library, function, body)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_expr(
    program: &Program,
    library: &BTreeMap<&str, BTreeMap<&str, usize>>,
    function: &str,
    expression: &Expr,
) -> Result<(), Fault> {
    match expression {
        Expr::Call(name, arguments) => {
            let called = program
                .functions
                .get(name)
                .ok_or_else(|| Fault::new(HOOK_ERROR, format!("unknown function {name}")))?;
            if called.parameters.len() != arguments.len() {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("{name} takes {} arguments", called.parameters.len()),
                ));
            }
            for argument in arguments {
                check_expr(program, library, function, argument)?;
            }
        }
        Expr::Method(object, name, arguments) => {
            if let Some(functions) = library.get(object.as_str()) {
                let arity = functions.get(name.as_str()).copied().ok_or_else(|| {
                    Fault::new(HOOK_ERROR, format!("unknown function {object}.{name}"))
                })?;
                if arity != arguments.len() {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        format!("{object}.{name} takes {arity} arguments"),
                    ));
                }
            } else if !METHODS.contains(&name.as_str()) {
                return Err(Fault::new(HOOK_ERROR, format!("unknown method .{name}()")));
            }
            for argument in arguments {
                check_expr(program, library, function, argument)?;
            }
        }
        Expr::Field(_, name) => {
            if !FIELDS.iter().any(|(field, _)| field == name) {
                return Err(Fault::new(HOOK_ERROR, format!("unknown field .{name}")));
            }
        }
        Expr::Not(inner) | Expr::Negate(inner) => check_expr(program, library, function, inner)?,
        Expr::Binary(_, left, right) => {
            check_expr(program, library, function, left)?;
            check_expr(program, library, function, right)?;
        }
        Expr::Index(object, index) => {
            check_expr(program, library, function, object)?;
            check_expr(program, library, function, index)?;
        }
        _ => {}
    }
    Ok(())
}

/// the outcome of one invocation.
pub enum Outcome {
    /// the hook finished; the messages hold its changes.
    Done,
    /// the hook failed; the messages are untouched.
    Failed(Fault),
}

enum Flow {
    Next,
    Break,
    Continue,
    Return(Value),
}

/// a running invocation and its budgets.
struct Run<'a> {
    program: &'a Program,
    frames: Vec<BTreeMap<String, Value>>,
    objects: Vec<(String, Message)>,
    writable: Vec<bool>,
    steps: u64,
    memory: usize,
    deadline: Instant,
}

/// runs the entry point of a phase over the messages. on success the messages
/// hold the changes; on failure they are untouched.
pub fn run(
    program: &Program,
    phase: crate::rewrite::Phase,
    request: &mut Message,
    response: &mut Message,
) -> Outcome {
    let entry = match phase {
        crate::rewrite::Phase::Request => "OnRequest",
        crate::rewrite::Phase::Response => "OnResponse",
    };
    let function = program.functions.get(entry).expect("compiled");
    let mut run = Run {
        program,
        frames: vec![BTreeMap::new()],
        objects: vec![
            ("req".to_owned(), request.clone()),
            ("resp".to_owned(), response.clone()),
        ],
        writable: vec![
            phase == crate::rewrite::Phase::Request,
            phase == crate::rewrite::Phase::Response,
        ],
        steps: 0,
        memory: 0,
        deadline: Instant::now() + HOOK_TIMEOUT,
    };
    let flow = run.call(function, Vec::new());
    match flow {
        Ok(Flow::Return(Value::Nil)) | Ok(Flow::Next | Flow::Break | Flow::Continue) => {
            request.clone_from(&run.objects[0].1);
            response.clone_from(&run.objects[1].1);
            Outcome::Done
        }
        Ok(Flow::Return(value)) => Outcome::Failed(Fault::new(HOOK_ERROR, value.text())),
        Err(fault) => Outcome::Failed(fault),
    }
}

impl<'a> Run<'a> {
    /// one step of the virtual machine.
    fn step(&mut self) -> Result<(), Fault> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(Fault::new("step_limit", "the hook exceeded 100000 steps"));
        }
        if self.steps % 256 == 0 && Instant::now() > self.deadline {
            return Err(Fault::new("timeout", "the hook exceeded 25 ms"));
        }
        Ok(())
    }

    /// charges an allocation to the hook.
    fn allocate(&mut self, weight: usize) -> Result<(), Fault> {
        self.step()?;
        self.memory += weight;
        if self.memory > MAX_MEMORY {
            return Err(Fault::new(
                "memory_limit",
                "the hook allocated more than 4 MiB",
            ));
        }
        Ok(())
    }

    fn charge(&mut self, value: &Value) -> Result<(), Fault> {
        let weight = value.weight();
        self.allocate(weight)
    }

    fn call(&mut self, function: &Function, arguments: Vec<Value>) -> Result<Flow, Fault> {
        if self.frames.len() >= MAX_DEPTH {
            return Err(Fault::new(
                "depth_limit",
                "the hook called more than 32 frames deep",
            ));
        }
        self.frames.push(
            function
                .parameters
                .iter()
                .cloned()
                .zip(arguments)
                .collect::<BTreeMap<_, _>>(),
        );
        let flow = self.statements(&function.body);
        self.frames.pop();
        flow
    }

    fn statements(&mut self, statements: &[Stmt]) -> Result<Flow, Fault> {
        for statement in statements {
            match statement {
                Stmt::Let(name, value) => {
                    let value = self.eval(value)?;
                    self.step()?;
                    self.frames
                        .last_mut()
                        .expect("a frame")
                        .insert(name.clone(), value);
                }
                Stmt::Assign(target, value) => {
                    let value = self.eval(value)?;
                    self.step()?;
                    self.assign(target, value)?;
                }
                Stmt::Update(target, operator, value) => {
                    let current = self.read(target)?;
                    let value = self.eval(value)?;
                    self.step()?;
                    let combined = self.binary(operator, current, value)?;
                    self.assign(target, combined)?;
                }
                Stmt::Eval(expression) => {
                    self.eval(expression)?;
                }
                Stmt::If(branches, otherwise) => {
                    for (condition, body) in branches {
                        if self.eval(condition)?.truth() {
                            return self.statements(body);
                        }
                    }
                    return self.statements(otherwise);
                }
                Stmt::For(condition, body) => loop {
                    self.step()?;
                    if let Some(condition) = condition
                        && !self.eval(condition)?.truth()
                    {
                        break;
                    }
                    match self.statements(body)? {
                        Flow::Next | Flow::Continue => {}
                        Flow::Break => break,
                        returning @ Flow::Return(_) => return Ok(returning),
                    }
                },
                Stmt::Return(value) => {
                    let value = match value {
                        Some(value) => self.eval(value)?,
                        None => Value::Nil,
                    };
                    return Ok(Flow::Return(value));
                }
                Stmt::Break => return Ok(Flow::Break),
                Stmt::Continue => return Ok(Flow::Continue),
            }
        }
        Ok(Flow::Next)
    }

    fn assign(&mut self, target: &Target, value: Value) -> Result<(), Fault> {
        match target {
            Target::Var(name) => {
                let defined = self
                    .frames
                    .iter()
                    .rev()
                    .any(|frame| frame.contains_key(name));
                if !defined {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        format!("unknown name {name}; declare it with let"),
                    ));
                }
                self.charge(&value)?;
                for frame in self.frames.iter_mut().rev() {
                    if frame.contains_key(name) {
                        frame.insert(name.clone(), value);
                        return Ok(());
                    }
                }
            }
            Target::Field(object, name) => return self.set_field(object, name, value),
            Target::Index(object, index) => {
                let index = self.eval(index)?;
                let container = self.eval(object)?;
                let updated = match (container, index) {
                    (Value::List(mut items), Value::Int(at)) => {
                        if at < 0 || at as usize >= items.len() {
                            return Err(Fault::new(HOOK_ERROR, "index out of range"));
                        }
                        self.charge(&value)?;
                        items[at as usize] = value;
                        Value::List(items)
                    }
                    (Value::Map(mut items), Value::Str(key)) => {
                        self.charge(&value)?;
                        items.insert(key, value);
                        Value::Map(items)
                    }
                    (Value::Bytes(mut bytes), Value::Int(at)) => {
                        let byte = match value {
                            Value::Int(number) if (0..=255).contains(&number) => number as u8,
                            _ => {
                                return Err(Fault::new(
                                    HOOK_ERROR,
                                    "a byte is an integer between 0 and 255",
                                ));
                            }
                        };
                        if at < 0 || at as usize >= bytes.len() {
                            return Err(Fault::new(HOOK_ERROR, "index out of range"));
                        }
                        bytes[at as usize] = byte;
                        Value::Bytes(bytes)
                    }
                    _ => {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            "this value cannot be indexed for writing",
                        ));
                    }
                };
                return self.store(object, updated);
            }
        }
        Ok(())
    }

    /// writes a value back into the variable or field that holds it.
    fn store(&mut self, expression: &Expr, value: Value) -> Result<(), Fault> {
        match expression {
            Expr::Ident(name) => self.assign(&Target::Var(name.clone()), value),
            Expr::Field(object, name) => self.set_field(object, name, value),
            Expr::Index(object, index) => {
                let index = self.eval(index)?;
                self.assign(
                    &Target::Index(
                        object.clone(),
                        Box::new(match index {
                            Value::Int(number) => Expr::Int(number),
                            Value::Str(text) => Expr::Str(text),
                            other => {
                                return Err(Fault::new(
                                    HOOK_ERROR,
                                    format!("{} is not an index", kind(&other)),
                                ));
                            }
                        }),
                    ),
                    value,
                )
            }
            _ => Err(Fault::new(
                HOOK_ERROR,
                "this value cannot be indexed for writing",
            )),
        }
    }

    fn read(&mut self, target: &Target) -> Result<Value, Fault> {
        match target {
            Target::Var(name) => Ok(self
                .frames
                .iter()
                .rev()
                .find_map(|frame| frame.get(name).cloned())
                .unwrap_or(Value::Nil)),
            Target::Field(object, name) => self.get_field(object, name),
            Target::Index(object, index) => {
                let index = self.eval(index)?;
                self.index(self.eval(object)?, index)
            }
        }
    }

    fn object(&self, name: &str) -> Result<usize, Fault> {
        self.objects
            .iter()
            .position(|(object, _)| object == name)
            .ok_or_else(|| Fault::new(HOOK_ERROR, format!("unknown name {name}")))
    }

    fn get_field(&mut self, object: &str, name: &str) -> Result<Value, Fault> {
        let at = self.object(object)?;
        self.step()?;
        let message = &self.objects[at].1;
        let value = match name {
            "Scheme" => Value::Str(message.scheme.clone()),
            "Host" => Value::Str(message.host.clone()),
            "Port" => Value::Int(message.port as i64),
            "Method" => Value::Str(message.method.clone()),
            "Path" => Value::Str(message.path.clone()),
            "RawQuery" => Value::Str(message.raw_query.clone()),
            "Headers" => {
                let mut headers: BTreeMap<String, Vec<Value>> = BTreeMap::new();
                for (key, value) in &message.headers {
                    headers
                        .entry(key.to_lowercase())
                        .or_default()
                        .push(Value::Str(value.clone()));
                }
                Value::Map(
                    headers
                        .into_iter()
                        .map(|(key, values)| (key, Value::List(values)))
                        .collect(),
                )
            }
            "Body" => Value::Bytes(message.body.clone()),
            "Status" => Value::Int(message.status as i64),
            other => return Err(Fault::new(HOOK_ERROR, format!("unknown field {other}"))),
        };
        self.charge(&value)?;
        Ok(value)
    }

    fn set_field(&mut self, object: &str, name: &str, value: Value) -> Result<(), Fault> {
        let at = self.object(object)?;
        if !self.writable[at] {
            return Err(Fault::new(
                "forbidden_mutation",
                format!("the {object} message is read-only in this phase"),
            ));
        }
        if !FIELDS
            .iter()
            .any(|(field, writable)| *field == name && *writable)
        {
            return Err(Fault::new(
                "forbidden_mutation",
                format!("{name} is read-only"),
            ));
        }
        let text = || -> Result<String, Fault> {
            match &value {
                Value::Str(text) => Ok(text.clone()),
                Value::Bytes(bytes) => Ok(String::from_utf8_lossy(bytes).into_owned()),
                other => Err(Fault::new(
                    HOOK_ERROR,
                    format!("{name} holds a string, not {}", kind(other)),
                )),
            }
        };
        let message = &mut self.objects[at].1;
        match name {
            "Method" => {
                let method = text()?.to_uppercase();
                let valid = !method.is_empty()
                    && method.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                    });
                if !valid || method == "CONNECT" {
                    return Err(Fault::new(
                        "forbidden_method",
                        "the method is not a token or is CONNECT",
                    ));
                }
                message.method = method;
            }
            "Path" => {
                let path = text()?;
                if !crate::rewrite::valid_path_query(&path) {
                    return Err(Fault::new(
                        "invalid_url",
                        "the path must start with a single /",
                    ));
                }
                message.path = path;
            }
            "RawQuery" => {
                let query = text()?;
                if query.contains(['\r', '\n', '\0']) || query.starts_with('?') {
                    return Err(Fault::new(
                        "invalid_url",
                        "the raw query holds no line break and no leading ?",
                    ));
                }
                message.raw_query = query;
            }
            "Headers" => {
                let Value::Map(headers) = &value else {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        "Headers holds a map of names to lists of values",
                    ));
                };
                let mut next = Vec::new();
                for (key, values) in headers {
                    let Value::List(values) = values else {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            "every header holds a list of values",
                        ));
                    };
                    for value in values {
                        let (canonical, value) = checked_header(key, &value.text())?;
                        next.push((canonical, value));
                    }
                }
                message.headers = next;
            }
            "Body" => {
                let bytes = value.bytes();
                if bytes.len() > MAX_BODY {
                    return Err(Fault::new("body_too_large", "the body exceeds 1 MiB"));
                }
                message.headers.retain(|(key, _)| {
                    !BODY_DEPENDENT_HEADERS.contains(&key.to_lowercase().as_str())
                });
                message.body = bytes;
            }
            "Status" => {
                if object == "req" {
                    return Err(Fault::new("forbidden_mutation", "Status belongs to resp"));
                }
                let Value::Int(status) = value else {
                    return Err(Fault::new("invalid_status", "Status holds an integer"));
                };
                if !(200..=599).contains(&status) || status == 204 || status == 304 {
                    return Err(Fault::new(
                        "invalid_status",
                        "the status is 200 to 599 without 204 and 304",
                    ));
                }
                message.status = status as u16;
            }
            _ => unreachable!("checked above"),
        }
        Ok(())
    }

    fn message_method(
        &mut self,
        at: usize,
        name: &str,
        arguments: Vec<Value>,
    ) -> Result<Value, Fault> {
        self.step()?;
        let object = self.objects[at].0.clone();
        if name == "GetHeader" {
            let [Value::Str(key)] = arguments.as_slice() else {
                return Err(Fault::new(HOOK_ERROR, "GetHeader takes a string"));
            };
            let found = self.objects[at]
                .1
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| Value::Str(value.clone()));
            return Ok(found.unwrap_or(Value::Str(String::new())));
        }
        if !self.writable[at] {
            return Err(Fault::new(
                "forbidden_mutation",
                format!("the {object} message is read-only in this phase"),
            ));
        }
        let message = &mut self.objects[at].1;
        match (name, arguments.as_slice()) {
            ("SetHeader", [Value::Str(key), Value::Str(value)]) => {
                let (canonical, value) = checked_header(key, value)?;
                message
                    .headers
                    .retain(|(name, _): &(String, String)| !name.eq_ignore_ascii_case(&canonical));
                message.headers.push((canonical, value));
            }
            ("AddHeader", [Value::Str(key), Value::Str(value)]) => {
                let (canonical, value) = checked_header(key, value)?;
                message.headers.push((canonical, value));
            }
            ("DelHeader", [Value::Str(key)]) => {
                message
                    .headers
                    .retain(|(name, _): &(String, String)| !name.eq_ignore_ascii_case(key));
            }
            _ => {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("{name} takes strings as named in the hook language"),
                ));
            }
        }
        Ok(Value::Nil)
    }

    fn eval(&mut self, expression: &Expr) -> Result<Value, Fault> {
        self.step()?;
        match expression {
            Expr::Int(number) => Ok(Value::Int(*number)),
            Expr::Float(number) => Ok(Value::Float(*number)),
            Expr::Str(text) => {
                let value = Value::Str(text.clone());
                self.charge(&value)?;
                Ok(value)
            }
            Expr::Bool(flag) => Ok(Value::Bool(*flag)),
            Expr::Nil => Ok(Value::Nil),
            Expr::Ident(name) => {
                if self.objects.iter().any(|(object, _)| object == name) {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        format!("{name} is a message; read or write its fields"),
                    ));
                }
                if let Some(value) = self.program.constants.get(name) {
                    return Ok(value.clone());
                }
                Ok(self
                    .frames
                    .iter()
                    .rev()
                    .find_map(|frame| frame.get(name).cloned())
                    .unwrap_or(Value::Nil))
            }
            Expr::Not(inner) => Ok(Value::Bool(!self.eval(inner)?.truth())),
            Expr::Negate(inner) => match self.eval(inner)? {
                Value::Int(number) => Ok(Value::Int(-number)),
                Value::Float(number) => Ok(Value::Float(-number)),
                other => Err(Fault::new(
                    HOOK_ERROR,
                    format!("cannot negate {}", kind(&other)),
                )),
            },
            Expr::Binary(operator, left, right) => {
                let left = self.eval(left)?;
                match operator {
                    "&&" if !left.truth() => Ok(left),
                    "||" if left.truth() => Ok(left),
                    "&&" | "||" => Ok(Value::Bool(self.eval(right)?.truth())),
                    _ => self.binary(operator, left, self.eval(right)?),
                }
            }
            Expr::Call(name, arguments) => {
                let arguments = arguments
                    .iter()
                    .map(|argument| self.eval(argument))
                    .collect::<Result<Vec<_>, _>>()?;
                let function =
                    self.program.functions.get(name).ok_or_else(|| {
                        Fault::new(HOOK_ERROR, format!("unknown function {name}"))
                    })?;
                match self.call(function, arguments)? {
                    Flow::Return(value) => Ok(value),
                    _ => Ok(Value::Nil),
                }
            }
            Expr::Method(object, name, arguments) => {
                let arguments = arguments
                    .iter()
                    .map(|argument| self.eval(argument))
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some(functions) = stdlib().get(object.as_str()) {
                    if functions.contains_key(name.as_str()) {
                        return self.library(object, name, arguments);
                    }
                }
                let at = self.object(object)?;
                self.message_method(at, name, arguments)
            }
            Expr::Field(object, name) => self.get_field(object, name),
            Expr::Index(object, index) => {
                let index = self.eval(index)?;
                self.index(self.eval(object)?, index)
            }
        }
    }

    fn index(&mut self, container: Value, index: Value) -> Result<Value, Fault> {
        match (container, index) {
            (Value::List(items), Value::Int(at)) => {
                Ok(items.get(at.max(0) as usize).cloned().unwrap_or(Value::Nil))
            }
            (Value::Map(items), Value::Str(key)) => {
                Ok(items.get(&key).cloned().unwrap_or(Value::Nil))
            }
            (Value::Bytes(bytes), Value::Int(at)) => Ok(Value::Int(
                bytes.get(at.max(0) as usize).copied().unwrap_or(0) as i64,
            )),
            (Value::Str(text), Value::Int(at)) => Ok(Value::Int(
                text.as_bytes()
                    .get(at.max(0) as usize)
                    .copied()
                    .unwrap_or(0) as i64,
            )),
            _ => Err(Fault::new(HOOK_ERROR, "this value cannot be indexed")),
        }
    }

    fn binary(&mut self, operator: &str, left: Value, right: Value) -> Result<Value, Fault> {
        let number = |value: &Value| -> Option<f64> {
            match value {
                Value::Int(number) => Some(*number as f64),
                Value::Float(number) => Some(*number),
                _ => None,
            }
        };
        let ordering = |left: &Value, right: &Value| -> Option<std::cmp::Ordering> {
            match (left, right) {
                (Value::Int(a), Value::Int(b)) => Some(a.cmp(b)),
                _ => number(left)?.partial_cmp(&number(right)?),
            }
        };
        Ok(match (operator, &left, &right) {
            ("==", _, _) | ("!=", _, _) => {
                let equal = left == right
                    || ordering(&left, &right)
                        .is_some_and(|order| order == std::cmp::Ordering::Equal);
                Value::Bool(if operator == "==" { equal } else { !equal })
            }
            ("<", _, _) | ("<=", _, _) | (">", _, _) | (">=", _, _) => {
                let order = match (&left, &right) {
                    (Value::Str(a), Value::Str(b)) => a.cmp(b),
                    _ => ordering(&left, &right)
                        .ok_or_else(|| Fault::new(HOOK_ERROR, "these values cannot be ordered"))?,
                };
                Value::Bool(match operator {
                    "<" => order == std::cmp::Ordering::Less,
                    "<=" => order != std::cmp::Ordering::Greater,
                    ">" => order == std::cmp::Ordering::Greater,
                    _ => order != std::cmp::Ordering::Less,
                })
            }
            ("+", Value::Str(a), Value::Str(b)) => {
                let joined = Value::Str(format!("{a}{b}"));
                self.charge(&joined)?;
                joined
            }
            ("+", Value::Bytes(a), Value::Bytes(b)) => {
                let mut bytes = a.clone();
                bytes.extend_from_slice(b);
                let joined = Value::Bytes(bytes);
                self.charge(&joined)?;
                joined
            }
            ("+", Value::List(a), Value::List(b)) => {
                let mut items = a.clone();
                items.extend(b.iter().cloned());
                let joined = Value::List(items);
                self.charge(&joined)?;
                joined
            }
            _ => {
                let a = number(&left).ok_or_else(|| {
                    Fault::new(HOOK_ERROR, format!("{} is not a number", kind(&left)))
                })?;
                let b = number(&right).ok_or_else(|| {
                    Fault::new(HOOK_ERROR, format!("{} is not a number", kind(&right)))
                })?;
                match (&left, &right) {
                    (Value::Int(a), Value::Int(b)) => {
                        let result = match operator {
                            "+" => a.checked_add(*b),
                            "-" => a.checked_sub(*b),
                            "*" => a.checked_mul(*b),
                            "/" => {
                                if *b == 0 {
                                    return Err(Fault::new(HOOK_ERROR, "division by zero"));
                                }
                                a.checked_div(*b)
                            }
                            "%" => {
                                if *b == 0 {
                                    return Err(Fault::new(HOOK_ERROR, "division by zero"));
                                }
                                a.checked_rem(*b)
                            }
                            _ => None,
                        };
                        Value::Int(
                            result.ok_or_else(|| Fault::new(HOOK_ERROR, "integer overflow"))?,
                        )
                    }
                    _ => Value::Float(match operator {
                        "+" => a + b,
                        "-" => a - b,
                        "*" => a * b,
                        "/" => a / b,
                        _ => a % b,
                    }),
                }
            }
        })
    }

    fn library(
        &mut self,
        package: &str,
        name: &str,
        arguments: Vec<Value>,
    ) -> Result<Value, Fault> {
        self.step()?;
        let text = |index: usize| -> Result<String, Fault> {
            arguments.get(index).map(Value::text).ok_or_else(|| {
                Fault::new(HOOK_ERROR, format!("{package}.{name} lacks an argument"))
            })
        };
        let bytes = |index: usize| -> Result<Vec<u8>, Fault> {
            arguments.get(index).map(Value::bytes).ok_or_else(|| {
                Fault::new(HOOK_ERROR, format!("{package}.{name} lacks an argument"))
            })
        };
        let value = match (package, name) {
            ("strings", "Contains") => Value::Bool(text(0)?.contains(&text(1)?)),
            ("strings", "HasPrefix") => Value::Bool(text(0)?.starts_with(&text(1)?)),
            ("strings", "HasSuffix") => Value::Bool(text(0)?.ends_with(&text(1)?)),
            ("strings", "Index") => Value::Int(text(0)?.find(&text(1)?).map_or(-1, |at| at as i64)),
            ("strings", "TrimPrefix") => Value::Str(
                text(0)?
                    .strip_prefix(&text(1)?)
                    .unwrap_or(&text(0)?)
                    .to_owned(),
            ),
            ("strings", "TrimSuffix") => Value::Str(
                text(0)?
                    .strip_suffix(&text(1)?)
                    .unwrap_or(&text(0)?)
                    .to_owned(),
            ),
            ("strings", "ToLower") => Value::Str(text(0)?.to_lowercase()),
            ("strings", "ToUpper") => Value::Str(text(0)?.to_uppercase()),
            ("strings", "TrimSpace") => Value::Str(text(0)?.trim().to_owned()),
            ("strings", "ReplaceAll") => Value::Str(text(0)?.replace(&text(1)?, &text(2)?)),
            ("strings", "Split") => Value::List(
                text(0)?
                    .split(&text(1)?)
                    .map(|part| Value::Str(part.to_owned()))
                    .collect(),
            ),
            ("strings", "Join") => {
                let Value::List(items) = arguments.first().cloned().unwrap_or(Value::Nil) else {
                    return Err(Fault::new(HOOK_ERROR, "strings.Join takes a list"));
                };
                Value::Str(
                    items
                        .iter()
                        .map(Value::text)
                        .collect::<Vec<_>>()
                        .join(&text(1)?),
                )
            }
            ("strings", "Repeat") => {
                let Value::Int(count) = arguments.get(1).cloned().unwrap_or(Value::Nil) else {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        "strings.Repeat takes an integer count",
                    ));
                };
                if !(0..=1_000_000).contains(&count)
                    || text(0)?.len() as i64 * count > MAX_BODY as i64
                {
                    return Err(Fault::new(
                        "memory_limit",
                        "strings.Repeat would allocate too much",
                    ));
                }
                Value::Str(text(0)?.repeat(count as usize))
            }
            ("bytes", "Contains") => Value::Bool(
                bytes(0)?
                    .windows(bytes(1)?.len().max(1))
                    .any(|window| window == bytes(1)?.as_slice()),
            ),
            ("bytes", "HasPrefix") => Value::Bool(bytes(0)?.starts_with(&bytes(1)?)),
            ("bytes", "HasSuffix") => Value::Bool(bytes(0)?.ends_with(&bytes(1)?)),
            ("bytes", "Equal") => Value::Bool(bytes(0)? == bytes(1)?),
            ("bytes", "Index") => Value::Int(
                match bytes(0)?
                    .windows(bytes(1)?.len().max(1))
                    .position(|window| window == bytes(1)?.as_slice())
                {
                    Some(at) => at as i64,
                    None => -1,
                },
            ),
            ("bytes", "TrimSpace") => Value::Bytes(
                String::from_utf8_lossy(&bytes(0)?)
                    .trim()
                    .as_bytes()
                    .to_vec(),
            ),
            ("bytes", "ToLower") => Value::Bytes(bytes(0)?.to_ascii_lowercase()),
            ("bytes", "ToUpper") => Value::Bytes(bytes(0)?.to_ascii_uppercase()),
            ("bytes", "ReplaceAll") => {
                Value::Bytes(replace_bytes(&bytes(0)?, &bytes(1)?, &bytes(2)?))
            }
            ("bytes", "Repeat") => {
                let Value::Int(count) = arguments.get(1).cloned().unwrap_or(Value::Nil) else {
                    return Err(Fault::new(
                        HOOK_ERROR,
                        "bytes.Repeat takes an integer count",
                    ));
                };
                if !(0..=1_000_000).contains(&count)
                    || bytes(0)?.len() as i64 * count > MAX_BODY as i64
                {
                    return Err(Fault::new(
                        "memory_limit",
                        "bytes.Repeat would allocate too much",
                    ));
                }
                Value::Bytes(bytes(0)?.repeat(count as usize))
            }
            ("json", "Decode") => {
                let decoded: serde_json::Value = serde_json::from_slice(&bytes(0)?)
                    .map_err(|_| Fault::new(HOOK_ERROR, "json.Decode: the body is not json"))?;
                json_to_value(decoded)?
            }
            ("json", "Marshal") => {
                let encoded = value_to_json(arguments.first().cloned().unwrap_or(Value::Nil))?;
                Value::Bytes(
                    serde_json::to_vec(&encoded)
                        .map_err(|error| Fault::new(HOOK_ERROR, error.to_string()))?,
                )
            }
            ("base64", "EncodeToString") => Value::Str(BASE64.encode(bytes(0)?)),
            ("base64", "URLEncodeToString") => Value::Str(URL_SAFE.encode(bytes(0)?)),
            ("base64", "DecodeString") => Value::Bytes(
                BASE64
                    .decode(text(0)?.trim())
                    .map_err(|_| Fault::new(HOOK_ERROR, "base64.DecodeString: not base64"))?,
            ),
            ("base64", "URLDecodeString") => {
                Value::Bytes(URL_SAFE.decode(text(0)?.trim()).map_err(|_| {
                    Fault::new(HOOK_ERROR, "base64.URLDecodeString: not url base64")
                })?)
            }
            ("hex", "EncodeToString") => {
                Value::Str(bytes(0)?.iter().map(|byte| format!("{byte:02x}")).collect())
            }
            ("hex", "DecodeString") => Value::Bytes(
                (0..text(0)?.len())
                    .step_by(2)
                    .map(|at| {
                        u8::from_str_radix(&text(0)?[at..at + 2], 16)
                            .map_err(|_| Fault::new(HOOK_ERROR, "hex.DecodeString: not hex"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            ("url", "QueryEscape") => Value::Str(
                bytes(0)?
                    .iter()
                    .map(|byte| match byte {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                            (*byte as char).to_string()
                        }
                        b' ' => "+".to_owned(),
                        other => format!("%{other:02X}"),
                    })
                    .collect(),
            ),
            ("url", "QueryUnescape") => Value::Bytes(query_unescape(&text(0)?)?),
            ("url", "ParseQuery") => {
                let mut map: BTreeMap<String, Value> = BTreeMap::new();
                for pair in text(0)?.split('&').filter(|pair| !pair.is_empty()) {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    let key = String::from_utf8_lossy(&query_unescape(key)?).into_owned();
                    let value =
                        Value::Str(String::from_utf8_lossy(&query_unescape(value)?).into_owned());
                    match map.entry(key).or_insert_with(|| Value::List(Vec::new())) {
                        Value::List(items) => items.push(value),
                        _ => unreachable!("built above"),
                    }
                }
                Value::Map(map)
            }
            ("url", "EncodeQuery") => {
                let Value::Map(map) = arguments.first().cloned().unwrap_or(Value::Nil) else {
                    return Err(Fault::new(HOOK_ERROR, "url.EncodeQuery takes a map"));
                };
                let mut pairs = Vec::new();
                for (key, value) in &map {
                    let Value::List(items) = value else {
                        return Err(Fault::new(
                            HOOK_ERROR,
                            "url.EncodeQuery takes a map of lists",
                        ));
                    };
                    for item in items {
                        let escape = |text: &str| {
                            text.bytes()
                                .map(|byte| match byte {
                                    b'A'..=b'Z'
                                    | b'a'..=b'z'
                                    | b'0'..=b'9'
                                    | b'-'
                                    | b'_'
                                    | b'.'
                                    | b'~' => (byte as char).to_string(),
                                    b' ' => "+".to_owned(),
                                    other => format!("%{other:02X}"),
                                })
                                .collect::<String>()
                        };
                        pairs.push(format!("{}={}", escape(key), escape(&item.text())));
                    }
                }
                Value::Str(pairs.join("&"))
            }
            ("regexp", "MatchString") => Value::Bool(pattern(text(0)?)?.is_match(&text(1)?)),
            ("regexp", "FindString") => Value::Str(
                pattern(text(0)?)?
                    .find(&text(1)?)
                    .map(|found| found.as_str().to_owned())
                    .unwrap_or_default(),
            ),
            ("regexp", "ReplaceAllString") => Value::Str(
                pattern(text(0)?)?
                    .replace_all(&text(1)?, text(2)?.as_str())
                    .into_owned(),
            ),
            ("sha256", "Sum256") => Value::Bytes(Sha256::digest(bytes(0)?).to_vec()),
            ("sha256", "Sum256Hex") => Value::Str(format!("{:x}", Sha256::digest(bytes(0)?))),
            ("hmac", "SHA256") => Value::Bytes(hmac_sha256(&bytes(0)?, &bytes(1)?).to_vec()),
            ("hmac", "SHA256Hex") => {
                Value::Str(format!("{:x}", hmac_sha256(&bytes(0)?, &bytes(1)?)))
            }
            ("strconv", "Atoi") => Value::Int(
                text(0)?
                    .trim()
                    .parse()
                    .map_err(|_| Fault::new(HOOK_ERROR, "strconv.Atoi: not an integer"))?,
            ),
            ("strconv", "Itoa") => Value::Str(match arguments.first() {
                Some(Value::Int(number)) => number.to_string(),
                _ => return Err(Fault::new(HOOK_ERROR, "strconv.Itoa takes an integer")),
            }),
            ("strconv", "ParseBool") => Value::Bool(match text(0)?.as_str() {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                _ => return Err(Fault::new(HOOK_ERROR, "strconv.ParseBool: not a bool")),
            }),
            ("strconv", "FormatBool") => {
                Value::Str(arguments.first().map(Value::text).unwrap_or_default())
            }
            ("error", "New") => Value::Str(text(0)?),
            _ => {
                return Err(Fault::new(
                    HOOK_ERROR,
                    format!("unknown function {package}.{name}"),
                ));
            }
        };
        self.charge(&value)?;
        Ok(value)
    }
}

/// a header name and value a hook may write.
fn checked_header(name: &str, value: &str) -> Result<(String, String), Fault> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
    let canonical = crate::rewrite::canonical_header(name).filter(|_| valid);
    let Some(canonical) = canonical else {
        return Err(Fault::new(
            "invalid_header",
            "the header name is not a token",
        ));
    };
    let lower = canonical.to_lowercase();
    if FORBIDDEN_HEADERS.contains(&lower.as_str())
        || lower.starts_with("proxy-")
        || lower == "x-acedia-replay-nonce"
    {
        return Err(Fault::new(
            "forbidden_header",
            format!("the header {canonical} cannot be written by a hook"),
        ));
    }
    if value.contains(['\r', '\n', '\0']) {
        return Err(Fault::new(
            "invalid_header",
            "a header value holds no line break or NUL byte",
        ));
    }
    Ok((canonical, value.to_owned()))
}

/// a regular expression of at most one kibibyte.
fn pattern(expression: String) -> Result<regex::Regex, Fault> {
    if expression.len() > MAX_PATTERN {
        return Err(Fault::new("hook_error", "the pattern exceeds 1 KiB"));
    }
    regex::Regex::new(&expression)
        .map_err(|error| Fault::new(HOOK_ERROR, format!("regexp: {error}")))
}

fn replace_bytes(source: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return source.to_vec();
    }
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor < source.len() {
        if source[cursor..].starts_with(from) {
            out.extend_from_slice(to);
            cursor += from.len();
        } else {
            out.push(source[cursor]);
            cursor += 1;
        }
    }
    out
}

fn query_unescape(text: &str) -> Result<Vec<u8>, Fault> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'%' if cursor + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[cursor + 1..cursor + 3]).unwrap_or("");
                out.push(
                    u8::from_str_radix(hex, 16)
                        .map_err(|_| Fault::new(HOOK_ERROR, "url: invalid escape"))?,
                );
                cursor += 3;
            }
            b'+' => {
                out.push(b' ');
                cursor += 1;
            }
            other => {
                out.push(other);
                cursor += 1;
            }
        }
    }
    Ok(out)
}

fn json_to_value(json: serde_json::Value) -> Result<Value, Fault> {
    Ok(match json {
        serde_json::Value::Null => Value::Nil,
        serde_json::Value::Bool(flag) => Value::Bool(flag),
        serde_json::Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Value::Int(int)
            } else if let Some(uint) = number.as_u64() {
                Value::Int(uint.min(i64::MAX as u64) as i64)
            } else {
                Value::Float(number.as_f64().unwrap_or_default())
            }
        }
        serde_json::Value::String(text) => Value::Str(text),
        serde_json::Value::Array(items) => Value::List(
            items
                .into_iter()
                .map(json_to_value)
                .collect::<Result<_, _>>()?,
        ),
        serde_json::Value::Object(items) => Value::Map(
            items
                .into_iter()
                .map(|(key, value)| Ok((key, json_to_value(value)?)))
                .collect::<Result<_, _>>()?,
        ),
    })
}

fn value_to_json(value: Value) -> Result<serde_json::Value, Fault> {
    Ok(match value {
        Value::Nil => serde_json::Value::Null,
        Value::Bool(flag) => serde_json::Value::Bool(flag),
        Value::Int(number) => number.into(),
        Value::Float(number) => serde_json::Number::from_f64(number)
            .map(serde_json::Value::Number)
            .ok_or_else(|| Fault::new(HOOK_ERROR, "json: a number is not finite"))?,
        Value::Str(text) => serde_json::Value::String(text),
        Value::Bytes(bytes) => {
            serde_json::Value::Array(bytes.into_iter().map(serde_json::Value::from).collect())
        }
        Value::List(items) => serde_json::Value::Array(
            items
                .into_iter()
                .map(value_to_json)
                .collect::<Result<_, _>>()?,
        ),
        Value::Map(items) => serde_json::Value::Object(
            items
                .into_iter()
                .map(|(key, value)| Ok((key, value_to_json(value)?)))
                .collect::<Result<_, _>>()?,
        ),
    })
}

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::engine::general_purpose::URL_SAFE;
use sha2::{Digest, Sha256};

/// rfc 2104 hmac over sha-256.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    for byte in block {
        inner.update([byte ^ 0x36]);
        outer.update([byte ^ 0x5c]);
    }
    inner.update(data);
    outer.update(inner.finalize());
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(source: &str) -> (Message, Message) {
        let program = compile(source, crate::rewrite::Phase::Request)
            .unwrap_or_else(|fault| panic!("{fault:?}"));
        let mut request = Message {
            scheme: "http".into(),
            host: "a.test".into(),
            port: 80,
            method: "GET".into(),
            path: "/one".into(),
            raw_query: "a=1".into(),
            headers: vec![
                ("X-Keep".into(), "yes".into()),
                ("X-Old".into(), "1".into()),
            ],
            status: 0,
            body: b"{}".to_vec(),
        };
        let mut response = Message::default();
        assert!(matches!(
            run(
                &program,
                crate::rewrite::Phase::Request,
                &mut request,
                &mut response
            ),
            Outcome::Done
        ));
        (request, response)
    }

    fn fails(source: &str) -> Fault {
        let program = compile(source, crate::rewrite::Phase::Request)
            .unwrap_or_else(|fault| panic!("{fault:?}"));
        let mut request = Message::default();
        let mut response = Message::default();
        match run(
            &program,
            crate::rewrite::Phase::Request,
            &mut request,
            &mut response,
        ) {
            Outcome::Failed(fault) => fault,
            Outcome::Done => panic!("the hook should have failed"),
        }
    }

    #[test]
    fn a_hook_reads_and_writes_the_request_with_the_virtual_library() {
        let (request, _) = request(
            r##"
            const prefix = "x-";
            fn sign(value) {
                return hmac.SHA256Hex("local-fixture-key", value);
            }
            fn OnRequest(req) {
                let token = req.GetHeader("X-Old");
                if strings.HasPrefix(token, "1") {
                    req.SetHeader("X-Signature", sign(token));
                    req.AddHeader("X-Keep", "again");
                    req.DelHeader("X-Old");
                }
                let query = url.ParseQuery(req.RawQuery);
                let decoded = json.Decode(req.Body);
                decoded["token"] = base64.EncodeToString(req.Path);
                decoded["role"] = "viewer";
                req.Body = json.Marshal(decoded);
                req.Path = strings.ReplaceAll(req.Path, "one", "two");
                req.RawQuery = url.EncodeQuery(query);
                req.SetHeader("X-Digest", hex.EncodeToString(sha256.Sum256(req.Body)));
                let n = strconv.Atoi("42");
                req.SetHeader("X-Count", strconv.Itoa(n + 1));
                let doc = json.Decode(req.Body);
                req.SetHeader("X-Role", doc["role"]);
                req.SetHeader("X-Prefix", prefix + strings.ToUpper("a"));
                req.SetHeader("X-Part", strings.Split("a-b-c", "-")[1]);
                let i = 0;
                for i < 3 {
                    req.AddHeader("X-Loop", strconv.Itoa(i));
                    i += 1;
                }
                req.SetHeader("X-Found", regexp.FindString("[0-9]+", "ab12cd"));
                req.SetHeader("X-Replaced", regexp.ReplaceAllString("[0-9]+", "a1b22", "#"));
            }
            "##,
        );
        assert_eq!(request.path, "/two");
        assert_eq!(request.raw_query, "a=1");
        assert_eq!(request.header("x-signature").unwrap().len(), 64);
        assert_eq!(request.header("x-keep"), Some("yes"));
        assert_eq!(
            request
                .headers
                .iter()
                .filter(|(name, _)| name == "X-Keep")
                .count(),
            2
        );
        assert!(request.header("x-old").is_none());
        assert_eq!(request.header("x-digest").unwrap().len(), 64);
        assert_eq!(request.header("x-count"), Some("43"));
        assert_eq!(request.header("x-role"), Some("viewer"));
        assert_eq!(request.header("x-prefix"), Some("x-A"));
        assert_eq!(request.header("x-part"), Some("b"));
        assert_eq!(request.header("x-found"), Some("12"));
        assert_eq!(request.header("x-replaced"), Some("a#b#"));
        assert_eq!(
            request
                .headers
                .iter()
                .filter(|(name, _)| name == "X-Loop")
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>(),
            ["0", "1", "2"]
        );
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["token"], "L3R3bw==");
        assert_eq!(body["role"], "viewer");
        // hmac-sha256 against a published test vector.
        let (_, _) = (request, ());
        assert_eq!(
            format!(
                "{:x}",
                hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")
            ),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn forbidden_changes_fail_with_their_class_and_leave_the_message_alone() {
        let cases: [(&str, &str); 8] = [
            (
                "fn OnRequest(req) { req.Host = \"other.test\"; }",
                "forbidden_mutation",
            ),
            (
                "fn OnRequest(req) { req.Method = \"CONNECT\"; }",
                "forbidden_method",
            ),
            (
                "fn OnRequest(req) { req.Path = \"//evil\"; }",
                "invalid_url",
            ),
            (
                "fn OnRequest(req) { req.SetHeader(\"Host\", \"evil\"); }",
                "forbidden_header",
            ),
            (
                "fn OnRequest(req) { req.SetHeader(\"X-Bad\", \"a\\rb\"); }",
                "invalid_header",
            ),
            (
                "fn OnRequest(req) { req.SetHeader(\"Proxy-Authorization\", \"x\"); }",
                "forbidden_header",
            ),
            (
                "fn OnRequest(req) { req.Body = strings.Repeat(\"x\", 1048577); }",
                "memory_limit",
            ),
            (
                "fn OnRequest(req) { return error.New(\"refused by the operator\"); }",
                "hook_error",
            ),
        ];
        for (source, class) in cases {
            assert_eq!(fails(source).class, class, "{source}");
        }
        // a body over the cap is refused before it is written.
        let program = compile(
            "fn OnRequest(req) { let b = bytes.Repeat(\"x\", 1048577); }",
            crate::rewrite::Phase::Request,
        )
        .unwrap();
        let mut message = Message::default();
        let mut other = Message::default();
        assert!(matches!(
            run(
                &program,
                crate::rewrite::Phase::Request,
                &mut message,
                &mut other
            ),
            Outcome::Failed(Fault {
                class: "memory_limit",
                ..
            })
        ));
        // a failed hook leaves its message untouched.
        let program = compile(
            "fn OnRequest(req) { req.SetHeader(\"X-First\", \"1\"); req.Method = \"CONNECT\"; }",
            crate::rewrite::Phase::Request,
        )
        .unwrap();
        let mut message = Message::default();
        let before = message.clone();
        assert!(matches!(
            run(
                &program,
                crate::rewrite::Phase::Request,
                &mut message,
                &mut Message::default()
            ),
            Outcome::Failed(_)
        ));
        assert_eq!(message, before);
        // in the response phase the request is read-only and the status is bounded.
        let program = compile(
            "fn OnResponse(req, resp) { req.SetHeader(\"X-No\", \"1\"); }",
            crate::rewrite::Phase::Response,
        )
        .unwrap();
        assert!(matches!(
            run(
                &program,
                crate::rewrite::Phase::Response,
                &mut message,
                &mut Message::default()
            ),
            Outcome::Failed(Fault {
                class: "forbidden_mutation",
                ..
            })
        ));
        for status in [199, 204, 304, 600] {
            let program = compile(
                &format!("fn OnResponse(req, resp) {{ resp.Status = {status}; }}"),
                crate::rewrite::Phase::Response,
            )
            .unwrap();
            assert!(matches!(
                run(
                    &program,
                    crate::rewrite::Phase::Response,
                    &mut message,
                    &mut Message::default()
                ),
                Outcome::Failed(Fault {
                    class: "invalid_status",
                    ..
                })
            ));
        }
        assert_eq!(
            fails("fn OnRequest(req) { return \"refused by the operator\"; }").detail,
            "refused by the operator"
        );
    }

    #[test]
    fn limits_are_enforced() {
        assert_eq!(
            fails("fn OnRequest(req) { for {} { } }").class,
            "step_limit"
        );
        assert_eq!(
            fails("fn loop() { loop(); } fn OnRequest(req) { loop(); }").class,
            "depth_limit"
        );
        assert_eq!(
            fails("fn OnRequest(req) { let a = []; for i < 4000 { a += [strings.Repeat(\"x\", 1000)]; i += 1; } }").class,
            "step_limit"
        );
        assert_eq!(
            fails("fn OnRequest(req) { let a = []; for i < 900 { a += [strings.Repeat(\"x\", 4000)]; i += 1; } }").class,
            "memory_limit"
        );
        let pattern = "a".repeat(1025);
        assert_eq!(
            fails(&format!(
                "fn OnRequest(req) {{ regexp.MatchString(\"{pattern}\", \"a\"); }}"
            ))
            .class,
            "hook_error"
        );
        assert_eq!(
            fails("fn OnRequest(req) { strconv.Atoi(\"nope\"); }").class,
            "hook_error"
        );
        assert_eq!(
            fails("fn OnRequest(req) { let x = 1 / 0; }").class,
            "hook_error"
        );
    }

    #[test]
    fn a_source_is_checked_before_it_can_run() {
        let refused = |source: &str| {
            compile(source, crate::rewrite::Phase::Request)
                .err()
                .map(|fault| fault.detail)
                .unwrap_or_default()
        };
        assert!(refused("fn helper() { }").contains("needs fn OnRequest"));
        assert!(refused("fn OnRequest(req, extra) { }").contains("takes 1 parameters"));
        assert!(refused("fn OnRequest(r) { }").contains("are named req"));
        assert!(
            refused("fn helper(req) { } fn OnRequest(req) { helper(req); }")
                .contains("cannot be named req")
        );
        assert!(refused("fn OnRequest(req) { unknown(1); }").contains("unknown function unknown"));
        assert!(
            refused("fn OnRequest(req) { strings.Nope(\"a\"); }")
                .contains("unknown function strings.Nope")
        );
        assert!(
            refused("fn OnRequest(req) { strings.Contains(\"a\"); }").contains("takes 2 arguments")
        );
        assert!(refused("fn OnRequest(req) { req.Nope(); }").contains("unknown method"));
        assert!(refused("fn OnRequest(req) { req.Nope; }").contains("unknown field"));
        assert!(refused("fn OnRequest(req) { os.Exit(1); }").contains("unknown method"));
        assert!(refused("fn OnRequest(req) { let x = ; }").contains("expected an expression"));
        // an undeclared name is caught when the hook runs.
        assert_eq!(fails("fn OnRequest(req) { x = 1; }").class, "hook_error");
    }
}
