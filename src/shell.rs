//! A small shell lexer for the guard: it finds each simple command in a
//! command line and its words, the way sh would, without running anything.
//!
//! It removes quotes, decodes `$'…'`, joins `\`-newline, skips comments,
//! splits on `; & && || | |& ( ) newline`, drops redirections, keeps heredoc
//! bodies as the command's stdin, and lexes `$(…)`, backticks and `<(…)` as
//! commands of their own. What it does not model exactly is an error, so the
//! guard can deny it: a quote, substitution or heredoc it cannot close, nesting
//! deeper than [`MAX_DEPTH`], `case` inside `$(…)`, and a quote, backslash,
//! backtick, `$(`, `<<` or newline inside `((…))`.

/// How deep substitutions and `sh -c` strings may nest.
pub const MAX_DEPTH: usize = 4;

/// One simple command: its words without quotes, and the text its heredoc or
/// here-string feeds it.
#[derive(Debug, Default)]
pub struct Command {
    pub words: Vec<String>,
    pub stdin: Option<String>,
}

/// The simple commands in `src`, nested `depth` levels deep.
pub fn parse(src: &str, depth: usize) -> Result<Vec<Command>, String> {
    within(depth)?;
    let mut lexer = Lexer::new(src, depth, Vec::new());
    lexer.script(None)?;
    let mut cmds = lexer.cmds;
    cmds.retain(|c| !c.words.is_empty());
    Ok(cmds)
}

pub fn within(depth: usize) -> Result<(), String> {
    match depth <= MAX_DEPTH {
        true => Ok(()),
        false => Err(format!("nested deeper than {MAX_DEPTH} levels")),
    }
}

struct Lexer {
    s: Vec<char>,
    i: usize,
    depth: usize,
    cmds: Vec<Command>,
    /// Heredocs whose bodies start at the next newline:
    /// (command, delimiter, body is literal, strip leading tabs).
    heredocs: Vec<(usize, String, bool, bool)>,
}

impl Lexer {
    fn new(src: &str, depth: usize, cmds: Vec<Command>) -> Self {
        let s = src.chars().collect();
        Lexer {
            s,
            i: 0,
            depth,
            cmds,
            heredocs: Vec::new(),
        }
    }

    fn at(&self, n: usize) -> Option<char> {
        self.s.get(self.i + n).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.at(0);
        self.i += 1;
        c
    }

    fn start(&mut self) -> usize {
        self.cmds.push(Command::default());
        self.cmds.len() - 1
    }

    /// Commands up to the end, or up to `close` (the `)` of `$(`).
    fn script(&mut self, close: Option<char>) -> Result<(), String> {
        let mut cur = self.start();
        let mut parens = 0usize;
        loop {
            let Some(c) = self.at(0) else {
                return match (close, self.heredocs.first()) {
                    (Some(_), _) => Err("unterminated $(".into()),
                    (None, Some((_, delim, ..))) => Err(format!("unterminated heredoc {delim}")),
                    (None, None) => Ok(()),
                };
            };
            let empty = self.cmds.get(cur).is_none_or(|c| c.words.is_empty());
            match c {
                ')' if parens == 0 && close == Some(')') => {
                    self.i += 1;
                    return Ok(());
                }
                ' ' | '\t' => self.i += 1,
                '\\' if self.at(1) == Some('\n') => self.i += 2,
                '#' => {
                    while self.at(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                '(' if self.at(1) == Some('(') => {
                    let start = self.i;
                    self.i += 2;
                    if !self.arith()? {
                        self.i = start + 1;
                        parens += 1;
                    }
                }
                '&' if self.at(1) == Some('>') => self.redirect(cur)?,
                '<' | '>' if self.at(1) != Some('(') => self.redirect(cur)?,
                ';' | '&' | '|' | '(' | ')' | '\n' => {
                    match c {
                        '(' => parens += 1,
                        ')' => parens = parens.saturating_sub(1),
                        _ => {}
                    }
                    self.i += 1;
                    if c == '\n' {
                        self.bodies()?;
                    }
                    if !empty {
                        cur = self.start();
                    }
                }
                _ => {
                    if let Some(w) = self.word()? {
                        // A `case` pattern's `)` would end `$(` early.
                        if close.is_some() && (w == "case" || w == "esac") {
                            return Err("case inside $(…)".into());
                        }
                        if let Some(cmd) = self.cmds.get_mut(cur) {
                            cmd.words.push(w);
                        }
                    }
                }
            }
        }
    }

    /// A redirection: its target is dropped, a heredoc is queued, and a
    /// here-string becomes the command's stdin.
    fn redirect(&mut self, cur: usize) -> Result<(), String> {
        let mut op = String::new();
        while let Some(c @ ('<' | '>' | '&' | '-')) = self.at(0) {
            if c == '-' && !op.starts_with("<<") {
                break;
            }
            op.push(c);
            self.i += 1;
        }
        if op == ">" && self.at(0) == Some('|') {
            self.i += 1;
        }
        while matches!(self.at(0), Some(' ' | '\t')) {
            self.i += 1;
        }
        let start = self.i;
        let target = self.word()?.ok_or("a redirection without a target")?;
        match op.as_str() {
            "<<" | "<<-" => {
                let raw = self.s.get(start..self.i).unwrap_or_default();
                let literal = raw.iter().any(|c| matches!(c, '\'' | '"' | '\\'));
                self.heredocs.push((cur, target, literal, op == "<<-"));
            }
            "<<<" => {
                if let Some(cmd) = self.cmds.get_mut(cur) {
                    cmd.stdin = Some(target);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Reads the bodies of the queued heredocs, which start after a newline.
    fn bodies(&mut self) -> Result<(), String> {
        for (cur, delim, literal, strip) in std::mem::take(&mut self.heredocs) {
            let mut body = String::new();
            loop {
                if self.i >= self.s.len() {
                    return Err(format!("unterminated heredoc {delim}"));
                }
                let rest = self.s.get(self.i..).unwrap_or_default();
                let line: String = rest.iter().take_while(|&&c| c != '\n').collect();
                self.i += line.chars().count() + 1;
                let line = if strip {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if line == delim {
                    break;
                }
                body.push_str(line);
                body.push('\n');
            }
            if !literal {
                self.nested(&body, |l| l.dquote(None).map(drop))?;
            }
            if let Some(cmd) = self.cmds.get_mut(cur) {
                cmd.stdin = Some(body);
            }
        }
        Ok(())
    }

    /// One word with its quotes removed; `None` for a file-descriptor number
    /// such as the `2` in `2>&1`.
    fn word(&mut self) -> Result<Option<String>, String> {
        let start = self.i;
        let mut w = String::new();
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' => break,
                '<' | '>' if self.at(1) != Some('(') => break,
                '<' | '>' => {
                    self.i += 2;
                    self.substitution()?;
                    w.push_str("<(…)");
                }
                '\'' => {
                    self.i += 1;
                    while let Some(c) = self.bump() {
                        if c == '\'' {
                            break;
                        }
                        w.push(c);
                    }
                    if self.i > self.s.len() {
                        return Err("unterminated '".into());
                    }
                }
                '"' => {
                    self.i += 1;
                    w.push_str(&self.dquote(Some('"'))?);
                }
                '\\' => {
                    self.i += 1;
                    match self.bump() {
                        Some('\n') => {}
                        Some(c) => w.push(c),
                        None => return Err("a trailing backslash".into()),
                    }
                }
                '$' => self.dollar(&mut w, false)?,
                '`' => self.backtick(&mut w, false)?,
                c => {
                    self.i += 1;
                    w.push(c);
                }
            }
        }
        let raw = self.s.get(start..self.i).unwrap_or_default();
        let fd = raw.iter().all(char::is_ascii_digit) && matches!(self.at(0), Some('<' | '>'));
        Ok((self.i > start && !fd).then_some(w))
    }

    /// The inside of `"…"` (or of an unquoted heredoc body, with no `end`).
    fn dquote(&mut self, end: Option<char>) -> Result<String, String> {
        let mut out = String::new();
        loop {
            match self.at(0) {
                None if end.is_none() => return Ok(out),
                None => return Err("unterminated \"".into()),
                Some(c) if Some(c) == end => {
                    self.i += 1;
                    return Ok(out);
                }
                Some('\\') => {
                    self.i += 1;
                    match self.bump() {
                        Some('\n') | None => {}
                        Some(c @ ('$' | '`' | '"' | '\\')) => out.push(c),
                        Some(c) => out.extend(['\\', c]),
                    }
                }
                Some('$') => self.dollar(&mut out, true)?,
                Some('`') => self.backtick(&mut out, end.is_some())?,
                Some(c) => {
                    self.i += 1;
                    out.push(c);
                }
            }
        }
    }

    /// `$'…'`, `$((…))`, `$(…)`, `${…}` or a plain `$`; `${NAME}` becomes `$NAME`.
    fn dollar(&mut self, w: &mut String, in_dquote: bool) -> Result<(), String> {
        match self.at(1) {
            Some('\'') if !in_dquote => {
                self.i += 2;
                w.push_str(&self.ansi()?);
            }
            Some('"') if !in_dquote => self.i += 1,
            Some('(') => {
                let start = self.i;
                self.i += 3;
                if self.s.get(start + 2) != Some(&'(') || !self.arith()? {
                    self.i = start + 2;
                    self.substitution()?;
                }
                w.push_str("$(…)");
            }
            Some('{') => {
                self.i += 2;
                let inner = self.deeper(Self::braces)?;
                let name = !inner.is_empty()
                    && inner.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
                match name {
                    true => w.extend(std::iter::once('$').chain(inner.chars())),
                    false => w.push_str(&format!("${{{inner}}}")),
                }
            }
            _ => {
                self.i += 1;
                w.push('$');
            }
        }
        Ok(())
    }

    /// The inside of `${…}`, with nested quotes, escapes and substitutions.
    fn braces(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut open = 1;
        loop {
            match self.at(0).ok_or("unterminated ${")? {
                '$' => self.dollar(&mut out, false)?,
                '`' => self.backtick(&mut out, false)?,
                '"' => {
                    self.i += 1;
                    out.push_str(&self.dquote(Some('"'))?);
                }
                '\\' => {
                    self.i += 1;
                    out.push(self.bump().ok_or("unterminated ${")?);
                }
                '\'' => {
                    self.i += 1;
                    while let Some(c) = self.bump().filter(|&c| c != '\'') {
                        out.push(c);
                    }
                    if self.i > self.s.len() {
                        return Err("unterminated '".into());
                    }
                }
                c => {
                    self.i += 1;
                    match c {
                        '{' => open += 1,
                        '}' if open == 1 => return Ok(out),
                        '}' => open -= 1,
                        _ => {}
                    }
                    out.push(c);
                }
            }
        }
    }

    /// The inside of `$'…'`, with its escapes decoded.
    fn ansi(&mut self) -> Result<String, String> {
        let mut out = String::new();
        loop {
            let c = match self.bump().ok_or("unterminated $'")? {
                '\'' => return Ok(out),
                '\\' => match self.bump().ok_or("unterminated $'")? {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    'e' | 'E' => '\x1b',
                    'x' => self.code(16, 2, 0),
                    'u' => self.code(16, 4, 0),
                    'U' => self.code(16, 8, 0),
                    d @ '0'..='7' => self.code(8, 2, d.to_digit(8).unwrap_or(0)),
                    c => c,
                },
                c => c,
            };
            out.push(c);
        }
    }

    /// Up to `max` more digits in `radix` after `acc`, as a character.
    fn code(&mut self, radix: u32, max: usize, mut acc: u32) -> char {
        for _ in 0..max {
            let Some(d) = self.at(0).and_then(|c| c.to_digit(radix)) else {
                break;
            };
            acc = acc.saturating_mul(radix).saturating_add(d);
            self.i += 1;
        }
        char::from_u32(acc).unwrap_or('\u{fffd}')
    }

    /// The inside of `((…))` after its opening, which is opaque: `false` at a
    /// lone `)`, as it was `( (…) …)`. Bash and this lexer may end it at
    /// different places, so what could hide that is an error.
    fn arith(&mut self) -> Result<bool, String> {
        let mut open = 0usize;
        loop {
            match self.bump().ok_or("unterminated ((")? {
                c @ ('\'' | '"' | '`' | '\\' | '\n') => return Err(format!("{c:?} inside ((…))")),
                '$' if self.at(0) == Some('(') => return Err("$( inside ((…))".into()),
                '<' if self.at(0) == Some('<') => return Err("<< inside ((…))".into()),
                '(' => open += 1,
                ')' if open == 0 => return Ok(self.bump() == Some(')')),
                ')' => open -= 1,
                _ => {}
            }
        }
    }

    /// `` `…` ``: its commands are lexed one level deeper. Inside `"…"`, `\"` is `"`.
    fn backtick(&mut self, w: &mut String, in_dquote: bool) -> Result<(), String> {
        self.i += 1;
        let mut inner = String::new();
        loop {
            match self.bump().ok_or("unterminated `")? {
                '`' => break,
                '\\' => match self.bump() {
                    Some(c @ ('`' | '\\' | '$')) => inner.push(c),
                    Some('"') if in_dquote => inner.push('"'),
                    Some(c) => inner.extend(['\\', c]),
                    None => {}
                },
                c => inner.push(c),
            }
        }
        w.push_str("`…`");
        self.nested(&inner, |l| l.script(None))
    }

    /// `$(…)` or `<(…)` after its opening: its commands, one level deeper.
    fn substitution(&mut self) -> Result<(), String> {
        self.deeper(|l| l.script(Some(')')))
    }

    /// Runs `f` one level deeper, or fails past [`MAX_DEPTH`].
    fn deeper<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        within(self.depth + 1)?;
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    /// Lexes `text` one level deeper, adding its commands to this lexer's.
    fn nested(
        &mut self,
        text: &str,
        f: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        within(self.depth + 1)?;
        let mut sub = Lexer::new(text, self.depth + 1, std::mem::take(&mut self.cmds));
        let result = f(&mut sub);
        self.cmds = sub.cmds;
        result
    }
}
