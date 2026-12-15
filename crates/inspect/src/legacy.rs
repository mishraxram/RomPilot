//! Pure static lexer & AST evaluator for Edify `updater-script` asserts.
//!
//! NEVER executes scripts, shell commands, or installs; parses only enough of the Edify grammar
//! to statically verify device identity assertions (`getprop`, `is_substring`, `==`, `!=`, `||`, `&&`, `!`, `abort`).

use probe::DeviceProfile;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyScriptEvaluation {
    pub verified: bool,
    pub details: String,
    pub warnings: Vec<String>,
    pub matched_device_asserts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Num(String),
    LParen,
    RParen,
    Comma,
    Semi,
    OrOr,
    AndAnd,
    EqEq,
    NotEq,
    Bang,
    Plus,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Strip `#` comments cleanly outside string literals.
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err("unterminated escape sequence in string literal".to_string());
                    }
                    let esc = match bytes[i] {
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        other => other as char,
                    };
                    s.push(esc);
                    i += 1;
                } else if bytes[i] == b'"' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    let ch = input[i..]
                        .chars()
                        .next()
                        .ok_or_else(|| "invalid UTF-8 in string literal".to_string())?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated string literal in updater-script".to_string());
            }
            out.push(Token::Str(s));
            continue;
        }
        if i + 1 < bytes.len() {
            let pair = &bytes[i..i + 2];
            match pair {
                b"||" => {
                    out.push(Token::OrOr);
                    i += 2;
                    continue;
                }
                b"&&" => {
                    out.push(Token::AndAnd);
                    i += 2;
                    continue;
                }
                b"==" => {
                    out.push(Token::EqEq);
                    i += 2;
                    continue;
                }
                b"!=" => {
                    out.push(Token::NotEq);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b';' => {
                out.push(Token::Semi);
                i += 1;
            }
            b'!' => {
                out.push(Token::Bang);
                i += 1;
            }
            b'+' => {
                out.push(Token::Plus);
                i += 1;
            }
            _ if b.is_ascii_digit() => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-')
                {
                    i += 1;
                }
                out.push(Token::Num(input[start..i].to_string()));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                out.push(Token::Ident(input[start..i].to_string()));
            }
            _ => {
                return Err(format!(
                    "unexpected character '{}' in updater-script",
                    b as char
                ));
            }
        }
    }

    Ok(out)
}

#[derive(Debug, Clone)]
enum Expr {
    Str(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_program(&mut self) -> Result<Vec<Expr>, String> {
        let mut stmts = Vec::new();
        while self.peek().is_some() {
            if matches!(self.peek(), Some(Token::Semi)) {
                self.next();
                continue;
            }
            let expr = self.parse_or()?;
            if matches!(self.peek(), Some(Token::Semi)) {
                self.next();
            }
            stmts.push(expr);
        }
        Ok(stmts)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_eq()?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next();
            let right = self.parse_eq()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_eq(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_concat()?;
        loop {
            match self.peek() {
                Some(Token::EqEq) => {
                    self.next();
                    let right = self.parse_concat()?;
                    left = Expr::Eq(Box::new(left), Box::new(right));
                }
                Some(Token::NotEq) => {
                    self.next();
                    let right = self.parse_concat()?;
                    left = Expr::Ne(Box::new(left), Box::new(right));
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        while matches!(self.peek(), Some(Token::Plus)) {
            self.next();
            let right = self.parse_unary()?;
            left = Expr::Concat(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Some(Token::Bang)) {
            self.next();
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.next().cloned() {
            Some(Token::Str(s)) => Ok(Expr::Str(s)),
            Some(Token::Num(n)) => Ok(Expr::Str(n)),
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                if matches!(self.peek(), Some(Token::Semi)) {
                    self.next();
                }
                if !matches!(self.next(), Some(Token::RParen)) {
                    return Err("missing closing ')' in updater-script expression".to_string());
                }
                Ok(inner)
            }
            Some(Token::Ident(name)) => {
                if !matches!(self.peek(), Some(Token::LParen)) {
                    return Err(format!("bare identifier '{name}' without call parens"));
                }
                self.next(); // '('
                let mut args = Vec::new();
                if !matches!(self.peek(), Some(Token::RParen)) {
                    loop {
                        args.push(self.parse_or()?);
                        // Real Edify scripts sometimes end `abort("msg");` with a `;` before `)`.
                        if matches!(self.peek(), Some(Token::Semi)) {
                            self.next();
                        }
                        match self.peek() {
                            Some(Token::Comma) => {
                                self.next();
                            }
                            Some(Token::RParen) => break,
                            _ => {
                                return Err(format!(
                                    "malformed argument list in call '{name}(...)'"
                                ));
                            }
                        }
                    }
                }
                self.next(); // ')'
                Ok(Expr::Call(name, args))
            }
            _ => Err("unexpected token in updater-script".to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Text(String),
    Aborted(String),
}

impl Val {
    fn is_truthy(&self) -> bool {
        match self {
            Val::Text(s) => !s.is_empty(),
            Val::Aborted(_) => false,
        }
    }
}

fn lookup_profile_prop(
    profile: &DeviceProfile,
    key: &str,
    seen_device_props: &mut BTreeSet<String>,
) -> String {
    match key {
        "ro.product.device"
        | "ro.build.product"
        | "ro.product.vendor.device"
        | "ro.product.system.device"
        | "ro.product.odm.device" => {
            seen_device_props.insert(key.to_string());
            profile
                .properties
                .get(key)
                .filter(|v| !v.is_empty())
                .unwrap_or(&profile.codename)
                .clone()
        }
        "ro.product.model" => profile.model.clone(),
        "ro.build.version.release" => profile.android_version.clone().unwrap_or_default(),
        _ => profile.properties.get(key).cloned().unwrap_or_default(),
    }
}

fn eval_expr(
    expr: &Expr,
    profile: &DeviceProfile,
    seen_device_props: &mut BTreeSet<String>,
) -> Result<Val, String> {
    match expr {
        Expr::Str(s) => Ok(Val::Text(s.clone())),
        Expr::Concat(a, b) => {
            let lhs = eval_expr(a, profile, seen_device_props)?;
            if let Val::Aborted(msg) = lhs {
                return Ok(Val::Aborted(msg));
            }
            let rhs = eval_expr(b, profile, seen_device_props)?;
            match (lhs, rhs) {
                (Val::Text(l), Val::Text(r)) => Ok(Val::Text(format!("{l}{r}"))),
                (_, Val::Aborted(msg)) | (Val::Aborted(msg), _) => Ok(Val::Aborted(msg)),
            }
        }
        Expr::Not(inner) => match eval_expr(inner, profile, seen_device_props)? {
            Val::Aborted(msg) => Ok(Val::Aborted(msg)),
            val => Ok(Val::Text(
                if val.is_truthy() { "" } else { "t" }.to_string(),
            )),
        },
        Expr::Eq(a, b) => {
            let lhs = eval_expr(a, profile, seen_device_props)?;
            if let Val::Aborted(msg) = lhs {
                return Ok(Val::Aborted(msg));
            }
            let rhs = eval_expr(b, profile, seen_device_props)?;
            match (lhs, rhs) {
                (Val::Text(l), Val::Text(r)) => {
                    Ok(Val::Text(if l == r { "t" } else { "" }.to_string()))
                }
                (_, Val::Aborted(msg)) | (Val::Aborted(msg), _) => Ok(Val::Aborted(msg)),
            }
        }
        Expr::Ne(a, b) => {
            let lhs = eval_expr(a, profile, seen_device_props)?;
            if let Val::Aborted(msg) = lhs {
                return Ok(Val::Aborted(msg));
            }
            let rhs = eval_expr(b, profile, seen_device_props)?;
            match (lhs, rhs) {
                (Val::Text(l), Val::Text(r)) => {
                    Ok(Val::Text(if l != r { "t" } else { "" }.to_string()))
                }
                (_, Val::Aborted(msg)) | (Val::Aborted(msg), _) => Ok(Val::Aborted(msg)),
            }
        }
        Expr::Or(a, b) => {
            let lhs = eval_expr(a, profile, seen_device_props)?;
            if let Val::Aborted(msg) = lhs {
                return Ok(Val::Aborted(msg));
            }
            if lhs.is_truthy() {
                return Ok(Val::Text("t".to_string()));
            }
            let rhs = eval_expr(b, profile, seen_device_props)?;
            if let Val::Aborted(msg) = rhs {
                return Ok(Val::Aborted(msg));
            }
            Ok(Val::Text(
                if rhs.is_truthy() { "t" } else { "" }.to_string(),
            ))
        }
        Expr::And(a, b) => {
            let lhs = eval_expr(a, profile, seen_device_props)?;
            if let Val::Aborted(msg) = lhs {
                return Ok(Val::Aborted(msg));
            }
            if !lhs.is_truthy() {
                return Ok(Val::Text(String::new()));
            }
            let rhs = eval_expr(b, profile, seen_device_props)?;
            if let Val::Aborted(msg) = rhs {
                return Ok(Val::Aborted(msg));
            }
            Ok(Val::Text(
                if rhs.is_truthy() { "t" } else { "" }.to_string(),
            ))
        }
        Expr::Call(name, args) => match name.as_str() {
            "getprop" => {
                if args.len() != 1 {
                    return Err("getprop expects 1 argument".to_string());
                }
                match eval_expr(&args[0], profile, seen_device_props)? {
                    Val::Text(key) => Ok(Val::Text(lookup_profile_prop(
                        profile,
                        &key,
                        seen_device_props,
                    ))),
                    Val::Aborted(msg) => Ok(Val::Aborted(msg)),
                }
            }
            "is_substring" => {
                if args.len() != 2 {
                    return Err("is_substring expects 2 arguments".to_string());
                }
                let needle = match eval_expr(&args[0], profile, seen_device_props)? {
                    Val::Text(s) => s,
                    Val::Aborted(msg) => return Ok(Val::Aborted(msg)),
                };
                let hay = match eval_expr(&args[1], profile, seen_device_props)? {
                    Val::Text(s) => s,
                    Val::Aborted(msg) => return Ok(Val::Aborted(msg)),
                };
                Ok(Val::Text(
                    if !needle.is_empty() && hay.contains(&needle) {
                        "t"
                    } else {
                        ""
                    }
                    .to_string(),
                ))
            }
            "abort" => {
                let msg = if let Some(first) = args.first() {
                    match eval_expr(first, profile, seen_device_props)? {
                        Val::Text(s) | Val::Aborted(s) => s,
                    }
                } else {
                    "aborted".to_string()
                };
                Ok(Val::Aborted(msg))
            }
            other => Err(format!(
                "unsupported function '{other}' inside assert expression (failing closed)"
            )),
        },
    }
}

const DISPLAY_OR_NON_ASSERT_OPS: &[&str] = &[
    "ui_print",
    "show_progress",
    "set_progress",
    "package_extract_dir",
    "package_extract_file",
    "block_image_update",
    "mount",
    "unmount",
    "format",
    "delete",
    "delete_recursive",
    "symlink",
    "set_metadata",
    "set_metadata_recursive",
    "run_program",
    "ifelse",
    "sleep",
];

/// Parses and statically evaluates `META-INF/com/google/android/updater-script` asserts.
pub fn evaluate_updater_script(profile: &DeviceProfile, script: &str) -> LegacyScriptEvaluation {
    let script = script.strip_prefix('\u{feff}').unwrap_or(script);
    let tokens = match tokenize(script) {
        Ok(toks) => toks,
        Err(err) => {
            return LegacyScriptEvaluation {
                verified: false,
                details: format!("Cannot parse legacy updater-script safely (L0): {err}"),
                warnings: Vec::new(),
                matched_device_asserts: 0,
            };
        }
    };

    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
    };
    let stmts = match parser.parse_program() {
        Ok(s) => s,
        Err(err) => {
            return LegacyScriptEvaluation {
                verified: false,
                details: format!("Cannot parse legacy updater-script AST cleanly (L0): {err}"),
                warnings: Vec::new(),
                matched_device_asserts: 0,
            };
        }
    };

    let mut matched_device_asserts = 0usize;
    let mut non_assert_warnings = Vec::new();
    let mut saw_program_exec = false;

    for stmt in &stmts {
        match stmt {
            Expr::Call(name, args) if name == "assert" => {
                if args.is_empty() {
                    return LegacyScriptEvaluation {
                        verified: false,
                        details: "Empty assert() in legacy updater-script refused (L0)."
                            .to_string(),
                        warnings: non_assert_warnings,
                        matched_device_asserts,
                    };
                }
                for arg in args {
                    let mut seen_props = BTreeSet::new();
                    match eval_expr(arg, profile, &mut seen_props) {
                        Ok(Val::Aborted(msg)) => {
                            return LegacyScriptEvaluation {
                                verified: false,
                                details: format!(
                                    "Legacy updater-script device assert failed: {msg}"
                                ),
                                warnings: non_assert_warnings,
                                matched_device_asserts,
                            };
                        }
                        Ok(val) if !val.is_truthy() => {
                            return LegacyScriptEvaluation {
                                verified: false,
                                details: format!(
                                    "Legacy updater-script assertion returned false for '{}'.",
                                    profile.codename
                                ),
                                warnings: non_assert_warnings,
                                matched_device_asserts,
                            };
                        }
                        Ok(_) => {
                            if !seen_props.is_empty() {
                                matched_device_asserts += 1;
                            }
                        }
                        Err(err) => {
                            return LegacyScriptEvaluation {
                                verified: false,
                                details: format!(
                                    "Unverifiable assert expression in updater-script (refusing fail-closed): {err}"
                                ),
                                warnings: non_assert_warnings,
                                matched_device_asserts,
                            };
                        }
                    }
                }
            }
            Expr::Call(name, _) if name == "abort" => {
                return LegacyScriptEvaluation {
                    verified: false,
                    details: "Unconditional abort() statement found in updater-script.".to_string(),
                    warnings: non_assert_warnings,
                    matched_device_asserts,
                };
            }
            Expr::Call(name, _) if name == "run_program" => {
                saw_program_exec = true;
            }
            Expr::Call(name, _) if DISPLAY_OR_NON_ASSERT_OPS.contains(&name.as_str()) => {}
            _ => {
                return LegacyScriptEvaluation {
                    verified: false,
                    details: "Unsupported top-level updater-script syntax cannot be verified statically (L0)."
                        .to_string(),
                    warnings: non_assert_warnings,
                    matched_device_asserts,
                };
            }
        }
    }

    if saw_program_exec {
        non_assert_warnings.push(
            "Archive updater-script references run_program(...); RomPilot parsed assertions read-only and never executes installer scripts."
                .to_string(),
        );
    }

    if matched_device_asserts == 0 {
        return LegacyScriptEvaluation {
            verified: false,
            details: "Legacy updater-script lacks a verifiable device identity assert() (cannot confirm device fit)."
                .to_string(),
            warnings: non_assert_warnings,
            matched_device_asserts,
        };
    }

    LegacyScriptEvaluation {
        verified: true,
        details: format!(
            "Verified {matched_device_asserts} static updater-script device assertion(s) for '{}' without executing scripts.",
            profile.codename
        ),
        warnings: non_assert_warnings,
        matched_device_asserts,
    }
}
