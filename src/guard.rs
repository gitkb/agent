//! Deterministic destructive command detection and file path sandboxing for
//! Claude Code PreToolUse hooks.
//!
//! Reads hook JSON from stdin, evaluates the tool input, and returns structured
//! JSON to block or allow execution. No LLM evaluation: the command is lexed
//! (`crate::shell`) and judged by its arguments, in Rust.
//!
//! Two modes:
//! - **Bash guard**: Evaluates Bash commands for destructive operations (always active).
//! - **File path sandbox**: When `AGENT_ALLOWED_PATHS` is set, restricts Edit/Write/Read/
//!   NotebookEdit tools to allowed directory prefixes. Inactive in interactive mode.
//!
//! The built-in rules live in this file. `~/.claude/agent-guard.toml` and then
//! `.claude/agent-guard.toml` can turn them off, reword them, or add regex
//! rules, by id. Anything the guard cannot read or parse denies the command.

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

// ── Policy ──────────────────────────────────────────────

/// The built-in rules: id, and the reason shown when it denies.
const BUILTINS: [(&str, &str); 8] = [
    ("meta.git.force_push", "git push with --force, -f, a +refspec, --mirror, --delete or :branch rewrites or deletes remote branches; commits it drops may exist nowhere else. Safer alternatives:\n- git push --force-with-lease (on its own, without --force) refuses if the remote moved\n- git fetch, then git branch backup/<name> origin/<branch> to keep the remote tip"),
    ("meta.git.reset_hard", "git reset --hard destroys uncommitted work. Safer alternatives:\n- Commit, or git stash push -u -m <msg>, to keep the work first\n- git reflog to find and go back to an earlier commit (commits only)"),
    ("meta.git.clean_force", "git clean -fd removes untracked files and directories permanently. Safer alternatives:\n- git clean -nd (dry run: preview what would be removed)\n- git stash push -u -m <msg> to keep untracked files instead"),
    ("meta.git.checkout_dot", "git checkout ., checkout -f, restore . and switch -f throw away every uncommitted change. Safer alternatives:\n- git checkout -- <specific-file> (target specific files)\n- git stash push -m <msg> to keep the changes instead"),
    ("meta.git.branch_force_delete", "git branch -D force-deletes a branch, losing commits that are merged nowhere. Safer alternatives:\n- git branch -d <branch> (safe delete: only works if merged)\n- git branch -v to check merge status first\n- git branch backup/<name> <branch> first to keep its commits"),
    ("meta.git.stash_drop", "git stash drop permanently removes a stash entry. Safer alternatives:\n- git stash list to review what will be dropped\n- git stash show <stash> to inspect contents first\n- git stash apply <stash> instead of pop (preserves the stash)"),
    ("meta.git.stash_clear", "git stash clear removes ALL stash entries permanently. Safer alternatives:\n- git stash list to review what will be cleared\n- git stash drop <stash> to remove specific entries one at a time"),
    ("meta.rm.dangerous_paths", "rm -r on ., .., /, ~, $HOME, *, .meta, a .git folder or a folder holding one destroys repos and the work in them. Safer alternatives:\n- Remove specific files or build folders instead\n- Commit and push work you want to keep first"),
];

/// How to write a policy file, for the error a bad one gives.
const POLICY_HELP: &str = "the guard reads schema_version = \"2\" with [[rules]] entries: \
a built-in id (such as meta.git.checkout_dot) may set only enabled and message; a new id \
needs deny = '<regex>' (matched against each command's words) and message. A schema 1.0 \
[[patterns]] file must be rewritten that way (see the agent README)";

/// A rule in force: a built-in (no `deny`) or a policy file's regex rule.
struct Rule {
    id: String,
    enabled: bool,
    message: String,
    deny: Option<Regex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    rules: Vec<RuleEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    id: String,
    enabled: Option<bool>,
    message: Option<String>,
    deny: Option<String>,
}

fn builtin_rules() -> Vec<Rule> {
    BUILTINS
        .iter()
        .map(|(id, message)| Rule {
            id: id.to_string(),
            enabled: true,
            message: message.to_string(),
            deny: None,
        })
        .collect()
}

/// The built-ins, overridden by id by each of `paths` that exists, in order.
/// A file that exists but cannot be read or used is an error naming it.
fn load_policy(paths: &[PathBuf]) -> Result<Vec<Rule>> {
    let mut rules = builtin_rules();
    for path in paths {
        let text = match std::fs::read_to_string(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            read => read.with_context(|| format!("cannot read guard policy {}", path.display()))?,
        };
        merge(&mut rules, &text)
            .with_context(|| format!("invalid guard policy {}", path.display()))?;
    }
    Ok(rules)
}

fn merge(rules: &mut Vec<Rule>, text: &str) -> Result<()> {
    let mut table: toml::Table = toml::from_str(text)?;
    let version = table.remove("schema_version");
    if version.as_ref().and_then(toml::Value::as_str) != Some("2") {
        bail!("{POLICY_HELP}");
    }
    let file: PolicyFile = toml::Value::Table(table).try_into()?;
    let mut seen = std::collections::HashSet::new();
    for entry in file.rules {
        let id = entry.id;
        if !seen.insert(id.clone()) {
            bail!("rule {id} appears twice");
        }
        let deny = entry.deny.as_deref().map(Regex::new).transpose();
        let deny = deny.with_context(|| format!("rule {id}: bad deny regex"))?;
        match rules.iter_mut().find(|r| r.id == id) {
            Some(rule) if rule.deny.is_none() && deny.is_some() => {
                bail!("rule {id} is built in: it may set only enabled and message")
            }
            Some(rule) => {
                rule.deny = deny.or(rule.deny.take());
                rule.enabled = entry.enabled.unwrap_or(rule.enabled);
                rule.message = entry.message.unwrap_or(std::mem::take(&mut rule.message));
            }
            None => {
                let (Some(deny), Some(message)) = (deny, entry.message) else {
                    bail!("rule {id} is new: it needs deny and message; {POLICY_HELP}")
                };
                let enabled = entry.enabled.unwrap_or(true);
                rules.push(Rule {
                    id,
                    enabled,
                    message,
                    deny: Some(deny),
                });
            }
        }
    }
    Ok(())
}

// ── Public API ──────────────────────────────────────────

/// Entry point for `agent guard`.
///
/// Reads PreToolUse hook JSON from stdin, evaluates the tool input,
/// prints denial JSON to stdout if blocked, exits silently if safe.
/// Every failure, a panic included, prints a denial and exits 0.
///
/// For Bash tools: judges the command by its arguments.
/// For Edit/Write/Read/NotebookEdit: validates file_path against `AGENT_ALLOWED_PATHS`.
pub fn handle_guard() -> Result<()> {
    // A denial it cannot write exits non-zero, which the hook reads as a block.
    std::panic::set_hook(Box::new(|info| {
        let denial = emit_denial(&format!(
            "agent guard failed ({info}), so it denies the call."
        ));
        std::process::exit(i32::from(denial.is_err()));
    }));
    let mut input = String::new();
    let reason = match std::io::stdin().read_to_string(&mut input) {
        Err(e) => Some(format!(
            "agent guard cannot read its input ({e}), so it denies the call."
        )),
        Ok(_) if input.trim().is_empty() => None,
        Ok(_) => judge_hook(&input),
    };
    match reason {
        Some(reason) => emit_denial(&reason).context("agent guard cannot write its denial"),
        None => Ok(()),
    }
}

/// The reason to deny one PreToolUse payload, if any.
fn judge_hook(input: &str) -> Option<String> {
    let Ok(hook) = serde_json::from_str::<Value>(input) else {
        return Some(
            "agent guard cannot read the hook input (not JSON), so it denies the call.".into(),
        );
    };
    let tool = hook["tool_name"].as_str().unwrap_or_default();
    let tool_input = &hook["tool_input"];
    match tool.to_ascii_lowercase().as_str() {
        "edit" | "write" | "read" | "notebookedit" => {
            // Every path field present is checked, so a second one can't smuggle a path past.
            let paths: Vec<&str> = ["file_path", "notebook_path"]
                .iter()
                .filter(|key| !tool_input[**key].is_null())
                .map(|key| tool_input[*key].as_str().unwrap_or_default())
                .collect();
            if paths.is_empty() {
                let sandboxed =
                    std::env::var_os("AGENT_ALLOWED_PATHS").is_some_and(|v| !v.is_empty());
                return sandboxed
                    .then(|| format!("{tool} blocked: no file path provided for sandboxed tool."));
            }
            paths
                .iter()
                .find_map(|p| evaluate_file_path(tool, p))
                .map(|d| d.reason)
        }
        "" | "bash" | "shell" => {
            let command = match &tool_input["command"] {
                Value::String(command) => Some(command.clone()),
                Value::Array(words) => words
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()
                    .map(quote),
                _ => None,
            };
            let Some(command) = command else {
                return Some(format!(
                    "agent guard found no command string in this {tool} call, so it denies it."
                ));
            };
            evaluate_command(&command, hook["cwd"].as_str().map(Path::new))
        }
        _ => None,
    }
}

/// A denial reason returned when a destructive pattern is detected.
#[derive(Debug, Clone, PartialEq)]
pub struct DenyReason {
    pub reason: String,
}

/// Words quoted for the shell, joined by spaces.
fn quote<'w>(words: impl IntoIterator<Item = &'w str>) -> String {
    let quoted: Vec<String> = words
        .into_iter()
        .map(|w| format!("'{}'", w.replace('\'', r"'\''")))
        .collect();
    quoted.join(" ")
}

/// Emit a denial JSON response to stdout.
fn emit_denial(reason: &str) -> std::io::Result<()> {
    let output = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{output}")?;
    stdout.flush()
}

// ── File Path Sandboxing ────────────────────────────────

/// Validate a file path against `AGENT_ALLOWED_PATHS` (OS-native path list: `:` on Unix, `;` on Windows).
///
/// When the env var is unset or empty, all paths are allowed (interactive mode).
/// When set, the resolved path must start with at least one allowed prefix.
/// Resolves symlinks and `..` components to prevent path traversal escapes.
pub fn evaluate_file_path(tool_name: &str, file_path: &str) -> Option<DenyReason> {
    let allowed = match std::env::var_os("AGENT_ALLOWED_PATHS") {
        Some(v) if !v.is_empty() => v.to_string_lossy().to_string(),
        _ => return None, // No restriction in interactive mode
    };

    evaluate_file_path_with_allowed(tool_name, file_path, &allowed)
}

/// Inner implementation that accepts allowed paths explicitly (testable without env vars).
fn evaluate_file_path_with_allowed(
    tool_name: &str,
    file_path: &str,
    allowed: &str,
) -> Option<DenyReason> {
    // Reject empty and relative paths early — Claude Code should always send absolute paths,
    // so anything else is suspicious. This prevents CWD-dependent canonicalization surprises.
    let trimmed_path = file_path.trim();
    if trimmed_path.is_empty() || !Path::new(trimmed_path).is_absolute() {
        return Some(DenyReason {
            reason: format!(
                "{} blocked: path must be absolute, got '{}'.",
                tool_name, file_path
            ),
        });
    }

    // Resolve the path to catch traversal (../../..) and symlink escapes.
    // For files that don't exist yet (Write creating new file), resolve the parent.
    let resolved = resolve_path(trimmed_path);

    // Debug logging
    if std::env::var("META_DEBUG_GUARD").is_ok() {
        eprintln!(
            "[agent-guard] File path check: tool={}, path={}, resolved={}",
            tool_name, file_path, resolved
        );
    }

    // Use split_paths for OS-native parsing (`:` on Unix, `;` on Windows)
    for prefix in std::env::split_paths(std::ffi::OsStr::new(allowed)) {
        if prefix.as_os_str().is_empty() {
            continue;
        }
        // Resolve the prefix too, so symlinks match (e.g., /tmp -> /private/tmp on macOS)
        let resolved_prefix = resolve_path(&prefix.to_string_lossy());
        // Use Path::starts_with for component-aware comparison, preventing
        // prefix bypass (e.g., /tmp/safe matching /tmp/safevil)
        if Path::new(&resolved).starts_with(Path::new(&resolved_prefix)) {
            return None; // Path is within an allowed prefix
        }
    }

    Some(DenyReason {
        reason: format!(
            "{} blocked: '{}' is outside the allowed workspace. Stay within your worktree.",
            tool_name, file_path
        ),
    })
}

/// Resolve a file path to an absolute, canonical form.
/// Handles symlinks and `..` components. Falls back to the raw path if resolution fails.
///
/// Walks up the path tree to find the deepest existing ancestor, canonicalizes it,
/// then appends the remaining non-existent components. This ensures consistent
/// resolution even when only part of the path exists (e.g., `/tmp` is a symlink
/// to `/private/tmp` on macOS, but `/tmp/worktrees/myworktree` doesn't exist yet).
fn resolve_path(path: &str) -> String {
    let p = Path::new(path);

    // Try full canonicalize first (entire path exists)
    if let Ok(canonical) = p.canonicalize() {
        return canonical.to_string_lossy().to_string();
    }

    // Walk up the path tree to find the deepest existing ancestor,
    // then rebuild with remaining components.
    let mut to_append = Vec::new();
    let mut current = p.to_path_buf();

    while let Some(name) = current.file_name() {
        to_append.push(name.to_os_string());

        let Some(parent) = current.parent() else {
            break;
        };

        if let Ok(canonical) = parent.canonicalize() {
            let mut result = canonical;
            for component in to_append.iter().rev() {
                result = result.join(component);
            }
            // Normalize away any remaining `..` components to prevent traversal
            return normalize_path(&result).to_string_lossy().to_string();
        }
        current = parent.to_path_buf();
    }

    // Last resort: normalize and return (already absolute from Claude Code)
    normalize_path(Path::new(path))
        .to_string_lossy()
        .to_string()
}

/// Normalize a path by collapsing `.` and `..` components logically.
/// Unlike `canonicalize`, this does not require the path to exist.
fn normalize_path(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            _ => {
                normalized.push(component);
            }
        }
    }
    normalized
}

// ── Command Evaluation ──────────────────────────────────

/// Judges a Bash command line under the built-ins and the policy files in
/// force; the reason if it is denied. `cwd` is the hook's working directory;
/// without it, relative `rm` targets are not looked up on disk.
pub fn evaluate_command(command: &str, cwd: Option<&Path>) -> Option<String> {
    let home = dirs::home_dir().map(|home| home.join(".claude/agent-guard.toml"));
    let paths: Vec<PathBuf> = home
        .into_iter()
        .chain([".claude/agent-guard.toml".into()])
        .collect();
    let cwds: Vec<PathBuf> = cwd.map(Path::to_path_buf).into_iter().collect();
    match load_policy(&paths) {
        Ok(rules) => Judge { rules: &rules }.script(command, 0, &cwds),
        Err(e) => Some(format!(
            "agent guard cannot load its policy: {e:#}. Fix or remove the file."
        )),
    }
}

/// Whether the built-in rules deny `command` (for `agent score`).
pub fn is_destructive(command: &str) -> bool {
    Judge {
        rules: &builtin_rules(),
    }
    .script(command, 0, &[])
    .is_some()
}

/// Words that start a compound command or negate one, skipped before argv0.
const KEYWORDS: &str = "! { } if then else elif fi do done while until esac";

/// Commands that may run their stdin as a script.
const SHELLS: &str = "sh bash zsh dash ksh eval source";

/// Git's global options that take the next word as their value.
const GIT_VALUE_OPTIONS: &str =
    "-C -c --git-dir --work-tree --namespace --super-prefix --config-env --attr-source";

/// The id of the rule for `rm` (and `find -delete`).
const RM_RULE: &str = "meta.rm.dangerous_paths";

/// Whether `word` is one of the space-separated `words`.
fn one_of(words: &str, word: &str) -> bool {
    words.split(' ').any(|w| w == word)
}

fn cannot_parse(e: &str) -> String {
    format!(
        "agent guard cannot parse this command: {e}. It cannot tell whether it is destructive, so write it more plainly."
    )
}

struct Judge<'a> {
    rules: &'a [Rule],
}

impl Judge<'_> {
    /// The reason to deny a command line `depth` levels into `sh -c`, `eval`
    /// and the like. `cwds` are the folders it may run in (see [`folders`]).
    /// With a shell anywhere in it, every heredoc and here-string is judged
    /// as a script, wherever it goes.
    fn script(&self, command: &str, depth: usize, cwds: &[PathBuf]) -> Option<String> {
        let cmds = match crate::shell::parse(command, depth) {
            Ok(cmds) => cmds,
            Err(e) => return Some(cannot_parse(&e)),
        };
        let cwds = match depth {
            0 => folders(&cmds, cwds),
            _ => cwds.to_vec(),
        };
        let shell = cmds.iter().any(|c| runs_shell(&c.words));
        let mut bodies = cmds
            .iter()
            .filter_map(|c| c.stdin.as_deref().filter(|_| shell));
        bodies
            .find_map(|body| self.script(body, depth + 1, &cwds))
            .or_else(|| {
                cmds.iter()
                    .find_map(|c| self.command(&c.words, depth, &cwds))
            })
    }

    /// Unwraps one simple command to the program it runs, then applies the rules.
    fn command(&self, mut words: &[String], depth: usize, cwds: &[PathBuf]) -> Option<String> {
        if let Err(e) = crate::shell::within(depth) {
            return Some(cannot_parse(&e));
        }
        let (name, args) = loop {
            let [first, args @ ..] = skip_prefix(words) else {
                return None;
            };
            let name = basename(first);
            words = match name {
                "sudo" | "doas" | "env" | "command" | "exec" | "nohup" | "nice" | "time"
                | "timeout" | "setsid" | "stdbuf" => match unwrap(name, args) {
                    Err(e) => return Some(cannot_parse(&e)),
                    Ok((rest, Some(split))) => {
                        let rest = quote(rest.iter().map(String::as_str));
                        return self.script(&format!("env {split} {rest}"), depth + 1, cwds);
                    }
                    Ok((rest, None)) => rest,
                },
                "meta" => match meta_command(args) {
                    Some(inner) => inner,
                    None => break (name, args),
                },
                "sh" | "bash" | "zsh" | "dash" | "ksh" => return self.shell(args, depth, cwds),
                "eval" => return self.script(&args.join(" "), depth + 1, cwds),
                "find" => match self.find_exec(args, depth, cwds) {
                    Some(reason) => return Some(reason),
                    None => break (name, args),
                },
                _ => break (name, args),
            };
        };
        let mut normalized = vec![name];
        let hit = match name {
            "git" => {
                let sub = match git_command(args) {
                    Ok(sub) => sub,
                    Err(e) => return Some(e),
                };
                normalized.extend(sub.iter().map(String::as_str));
                sub.split_first()
                    .and_then(|(sub, rest)| git_rule(sub, rest))
            }
            _ => {
                normalized.extend(args.iter().map(String::as_str));
                let hit = match name {
                    "rm" => rm_rule(args, cwds),
                    "find" => finds_git(args) && args.iter().any(|a| a == "-delete"),
                    _ => false,
                };
                hit.then_some(RM_RULE)
            }
        };
        let line = normalized.join(" ");
        let rule = self
            .rules
            .iter()
            .filter(|r| r.enabled)
            .find(|r| match &r.deny {
                None => hit == Some(r.id.as_str()),
                Some(deny) => deny.is_match(&line),
            });
        rule.map(|r| r.message.clone())
    }

    /// `sh -c STR` judges STR (`-` ends the options); stdin is judged by
    /// [`Judge::script`]; a script file can't be seen; `+o` and the like deny.
    fn shell(&self, args: &[String], depth: usize, cwds: &[PathBuf]) -> Option<String> {
        let f = Flags::new(args, "oO", "rcfile init-file", true);
        let mut rest = args.get(f.rest..).unwrap_or_default();
        if let [dash, more @ ..] = rest {
            rest = if dash == "-" { more } else { rest };
        }
        match rest.first() {
            Some(arg) if arg.starts_with('+') => Some(cannot_parse("a shell option with +")),
            Some(script) if f.has(Some('c'), "") => self.script(script, depth + 1, cwds),
            _ => None,
        }
    }

    /// Judges each `-exec CMD … ;` of a `find`, with `{}` as `.git` when the
    /// find selects `.git` folders.
    fn find_exec(&self, mut args: &[String], depth: usize, cwds: &[PathBuf]) -> Option<String> {
        let git = finds_git(args);
        while let Some(at) = args
            .iter()
            .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
        {
            let cmd = args.get(at + 1..).unwrap_or_default();
            let end = cmd
                .iter()
                .position(|a| a == ";" || a == "+")
                .unwrap_or(cmd.len());
            let words: Vec<String> = cmd
                .get(..end)
                .unwrap_or_default()
                .iter()
                .map(|w| w.replace("{}", if git { ".git" } else { "{}" }))
                .collect();
            if let Some(reason) = self.command(&words, depth + 1, cwds) {
                return Some(reason);
            }
            args = cmd.get(end..).unwrap_or_default();
        }
        None
    }
}

/// `words` from the program on: without assignments, keywords and `function f`.
fn skip_prefix(mut words: &[String]) -> &[String] {
    while let [first, rest @ ..] = words {
        words = match first.as_str() {
            "function" => rest.get(1..).unwrap_or_default(),
            w if is_assignment(w) || one_of(KEYWORDS, w) => rest,
            _ => break,
        };
    }
    words
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// Whether a command names a shell, `eval` or `source` anywhere, or runs `.`.
fn runs_shell(words: &[String]) -> bool {
    let words = skip_prefix(words);
    let dot = match words.first().map(String::as_str) {
        Some(".") => true,
        Some(w) => one_of("command builtin time", w) && words.iter().any(|w| w == "."),
        None => false,
    };
    dot || words.iter().any(|w| one_of(SHELLS, basename(w)))
}

/// The folders a script may run `rm` in: `cwds`, every folder a `cd` or
/// `pushd` anywhere in it (or in a string or heredoc it passes on) names, from
/// `cwds` and from each other, and an empty path if one names a folder that
/// can't be known (`cd "$DIR"`, `cd -`).
fn folders(cmds: &[crate::shell::Command], cwds: &[PathBuf]) -> Vec<PathBuf> {
    fn targets(cmds: &[crate::shell::Command], depth: usize, out: &mut Vec<String>) {
        for c in cmds {
            for (i, w) in c.words.iter().enumerate() {
                if w == "cd" || w == "pushd" {
                    let args = c.words.get(i + 1..).unwrap_or_default();
                    let dir = args.iter().find(|a| *a == "-" || !a.starts_with('-'));
                    out.push(dir.map_or("~", String::as_str).into());
                }
            }
            let texts = c.words.iter().filter(|w| w.contains(char::is_whitespace));
            for text in texts.chain(c.stdin.as_ref()) {
                if let Ok(inner) = crate::shell::parse(text, depth + 1) {
                    targets(&inner, depth + 1, out);
                }
            }
        }
    }
    let mut dirs = Vec::new();
    targets(cmds, 0, &mut dirs);
    let dirs: Vec<PathBuf> = dirs.iter().map(|d| expand(d)).collect();
    let unknown = dirs.iter().any(|d| {
        let d = d.to_string_lossy();
        d == "-" || d.starts_with('~') || d.contains(['$', '`', '*', '?', '[', '{'])
    });
    let mut all = cwds.to_vec();
    let mut bases: Vec<PathBuf> = cwds.iter().cloned().chain([PathBuf::new()]).collect();
    for _ in 0..2 {
        bases = bases
            .iter()
            .flat_map(|base| dirs.iter().map(move |d| base.join(d)))
            .filter(|d| d.is_absolute())
            .collect();
        all.extend(bases.iter().cloned());
    }
    all.extend(unknown.then(PathBuf::new));
    all
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
    })
}

/// The command a wrapper such as `sudo -u x`, `env -i` or `timeout 5` runs,
/// and the words `env -S` puts in front of it; an error for an option it does
/// not know, or an `env -S` string it would have to unquote.
fn unwrap<'a>(
    wrapper: &str,
    args: &'a [String],
) -> Result<(&'a [String], Option<&'a str>), String> {
    // The options that take a value, then the other options.
    let (shorts, longs, flags, long_flags) = match wrapper {
        "sudo" | "doas" => (
            "ugCDhprtTUR",
            "user group host prompt close-from chdir chroot command-timeout other-user role type",
            "AbBEeHiKklNnPSsVv",
            "askpass background bell edit list login non-interactive preserve-env preserve-groups remove-timestamp reset-timestamp set-home shell stdin validate",
        ),
        "env" => ("uCS", "unset chdir split-string", "i0v", "ignore-environment null debug"),
        "nice" => ("n", "adjustment", "0123456789", ""),
        "timeout" => ("sk", "signal kill-after", "v", "foreground preserve-status verbose"),
        "stdbuf" => ("ioe", "input output error", "", ""),
        "exec" => ("a", "", "cl", ""),
        "time" => ("fo", "format output", "apqv", "append portability quiet verbose"),
        "command" => ("", "", "pvV", ""),
        "setsid" => ("", "", "cfw", "ctty fork wait"),
        _ => ("", "", "", ""),
    };
    let f = Flags::new(args, shorts, longs, true);
    let known = format!("{longs} {long_flags} help version");
    let unknown = f.opts.iter().find(|(opt, ..)| match *opt {
        Opt::Short(c) => !shorts.contains(c) && !flags.contains(c),
        Opt::Long(l) => l.is_empty() || !known.split(' ').any(|k| k.starts_with(l)),
    });
    if unknown.is_some() || args.get(f.rest).is_some_and(|a| a == "-") {
        return Err(format!("an option of {wrapper} it does not know"));
    }
    let splits: Vec<_> = (f.opts.iter())
        .filter(|(opt, ..)| match *opt {
            Opt::Short(c) => c == 'S',
            Opt::Long(l) => "split-string".starts_with(l),
        })
        .filter(|_| wrapper == "env")
        .collect();
    let skip = usize::from(wrapper == "timeout");
    match splits.as_slice() {
        [] => Ok((args.get(f.rest + skip..).unwrap_or_default(), None)),
        [(_, Some(split), end)]
            if !split.starts_with('-') && !split.contains(['\\', '\'', '"']) =>
        {
            Ok((args.get(*end..).unwrap_or_default(), Some(split)))
        }
        _ => Err("env -S with an option, quote, backslash or second -S".into()),
    }
}

/// What `meta [opts] exec [--] CMD` or `meta [opts] git …` runs in each repo.
fn meta_command(args: &[String]) -> Option<&[String]> {
    let longs = "config exclude include tag fields depth";
    let rest = args.get(Flags::new(args, "ceit", longs, true).rest..)?;
    match rest {
        [exec, dashes, inner @ ..] if exec == "exec" && dashes == "--" => Some(inner),
        [exec, inner @ ..] if exec == "exec" => Some(inner),
        [git, ..] if git == "git" => Some(rest),
        _ => None,
    }
}

/// git's subcommand and its arguments, after the global options; an error for
/// an alias defined inline with `-c alias.…`.
fn git_command(args: &[String]) -> Result<&[String], String> {
    let mut i = 0;
    while let Some(arg) = args.get(i).filter(|a| a.starts_with('-')) {
        let config = match arg.as_str() {
            "-c" | "--config-env" => {
                i += 1;
                args.get(i).map(String::as_str)
            }
            a if one_of(GIT_VALUE_OPTIONS, a) => {
                i += 1;
                None
            }
            a => a
                .strip_prefix("--config-env=")
                .or_else(|| a.strip_prefix("-c")),
        };
        if config.is_some_and(|c| c.to_ascii_lowercase().starts_with("alias.")) {
            return Err("git -c alias.… defines a git command inline, which agent guard cannot judge. Run the git command it stands for instead.".into());
        }
        i += 1;
    }
    Ok(args.get(i..).unwrap_or_default())
}

/// One option as written: a short letter or a long name.
#[derive(Clone, Copy)]
enum Opt<'a> {
    Short(char),
    Long(&'a str),
}

/// A command's arguments read the way git and getopt read them: short
/// clusters split (`-Df`) and end at a letter that takes a value (`-ekeep`,
/// `-e keep`); `--x=v`, and `--x v` for a long option that takes a value, are
/// one option; everything after `--` is an operand. With `posix`, so is
/// everything from the first operand on (`rest` is where that starts). Each
/// option has its value and the index of the argument after them.
struct Flags<'a> {
    opts: Vec<(Opt<'a>, Option<&'a str>, usize)>,
    operands: Vec<&'a str>,
    rest: usize,
}

impl<'a> Flags<'a> {
    /// `shorts` and the space-separated `longs` are the options that take a value.
    fn new(args: &'a [String], shorts: &str, longs: &str, posix: bool) -> Self {
        let mut f = Flags {
            opts: Vec::new(),
            operands: Vec::new(),
            rest: args.len(),
        };
        let mut i = 0;
        let next = |i: &mut usize| {
            *i += 1;
            args.get(*i - 1).map(String::as_str)
        };
        while let Some(arg) = next(&mut i) {
            if arg == "--" {
                f.rest = i;
                break;
            } else if let Some(long) = arg.strip_prefix("--") {
                let (name, value) = long
                    .split_once('=')
                    .map_or((long, None), |(n, v)| (n, Some(v)));
                let takes = value.is_none() && longs.split(' ').any(|l| l.starts_with(name));
                let value = if takes { next(&mut i) } else { value };
                f.opts.push((Opt::Long(name), value, i));
            } else if let Some(cluster) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
                for (at, c) in cluster.char_indices() {
                    if !shorts.contains(c) {
                        f.opts.push((Opt::Short(c), None, i));
                        continue;
                    }
                    let attached = cluster.get(at + c.len_utf8()..).filter(|v| !v.is_empty());
                    let value = attached.or_else(|| next(&mut i));
                    f.opts.push((Opt::Short(c), value, i));
                    break;
                }
            } else if posix {
                f.rest = i - 1;
                break;
            } else {
                f.operands.push(arg);
            }
        }
        f.operands
            .extend(args.iter().skip(f.rest).map(String::as_str));
        f
    }

    /// Whether `-short` or `--long` is given; any prefix of `long` counts, as
    /// git and getopt accept a unique one and refuse an ambiguous one.
    fn has(&self, short: Option<char>, long: &str) -> bool {
        self.opts.iter().any(|(opt, ..)| match *opt {
            Opt::Short(c) => short == Some(c),
            Opt::Long(l) => !l.is_empty() && long.starts_with(l),
        })
    }

    /// Whether an option that makes a command safe is in force: only its
    /// exact letter or full name counts, and a later `--no-…` cancels it.
    fn exempt(&self, short: char, long: &str) -> bool {
        self.opts.iter().fold(false, |on, (opt, ..)| match *opt {
            Opt::Short(c) if c == short => true,
            Opt::Long(l) if l == long => true,
            Opt::Long(l) => {
                let no = l.strip_prefix("no-").filter(|n| !n.is_empty());
                on && !no.is_some_and(|n| long.starts_with(n))
            }
            _ => on,
        })
    }
}

/// The built-in rule a git subcommand breaks, if any.
fn git_rule(sub: &str, args: &[String]) -> Option<&'static str> {
    let (shorts, longs) = match sub {
        "push" => ("o", "push-option repo receive-pack exec"),
        "clean" => ("e", "exclude"),
        "checkout" => ("bB", "orphan conflict"),
        "switch" => ("cC", "create force-create orphan conflict"),
        "restore" => ("s", "source"),
        "branch" => ("u", "set-upstream-to"),
        "stash" => ("m", "message"),
        _ => ("", ""),
    };
    let f = Flags::new(args, shorts, longs, false);
    let force = f.has(Some('f'), "force");
    let everything = f
        .operands
        .iter()
        .any(|p| matches!(normalize(p).as_str(), "." | ".." | "*" | ":" | ":(top)"));
    let rewrites = |p: &&str| p.starts_with('+') || (p.len() > 1 && p.starts_with(':'));
    let (id, hit) = match (sub, f.operands.first()) {
        ("push", _) => (
            "meta.git.force_push",
            !f.exempt('n', "dry-run")
                && (force
                    || f.has(None, "mirror")
                    || f.has(Some('d'), "delete")
                    || f.operands.iter().any(rewrites)),
        ),
        ("reset", _) => ("meta.git.reset_hard", f.has(None, "hard")),
        ("clean", _) => (
            "meta.git.clean_force",
            force && f.has(Some('d'), "dirs") && !f.exempt('n', "dry-run"),
        ),
        ("checkout", _) => ("meta.git.checkout_dot", force || everything),
        ("restore", _) => (
            "meta.git.checkout_dot",
            everything && (f.has(Some('W'), "worktree") || !f.exempt('S', "staged")),
        ),
        ("switch", _) => (
            "meta.git.checkout_dot",
            force || f.has(None, "discard-changes"),
        ),
        ("branch", _) => (
            "meta.git.branch_force_delete",
            f.has(Some('D'), "") || (force && f.has(Some('d'), "delete")),
        ),
        ("stash", Some(&"drop")) => ("meta.git.stash_drop", true),
        ("stash", Some(&"clear")) => ("meta.git.stash_clear", true),
        _ => return None,
    };
    hit.then_some(id)
}

/// `rm -r` of `.git` (or a glob matching it), of a folder holding one (looked
/// up from each of `cwds`), of `.meta`, or of the workspace, home or root; any
/// `rm -r` when one of `cwds` is unknown (empty).
fn rm_rule(args: &[String], cwds: &[PathBuf]) -> bool {
    let f = Flags::new(args, "", "", false);
    let dangerous = |p: &str| {
        let n = normalize(p);
        let last = n.rsplit('/').next().unwrap_or_default();
        holds_git_name(&n)
            || matches!(last, ".meta" | ".meta.yaml" | ".meta.yml")
            || n.split('/')
                .all(|part| matches!(part, "" | "." | ".." | "~" | "$HOME" | "$PWD" | "*" | ".*"))
    };
    let holds_git = |p: &str| {
        let p = expand(p);
        (p.is_absolute() && p.join(".git").exists())
            || cwds.iter().any(|cwd| cwd.join(&p).join(".git").exists())
    };
    let unknown = cwds.iter().any(|cwd| cwd.as_os_str().is_empty());
    (f.has(Some('r'), "recursive") || f.has(Some('R'), ""))
        && (unknown || f.operands.iter().any(|p| dangerous(p) || holds_git(p)))
}

/// Whether a `find` may reach `.git`: any of its arguments (a start path or
/// the value of `-name`, `-ipath`…) has a `.git` part, in any case.
fn finds_git(args: &[String]) -> bool {
    args.iter().any(|a| holds_git_name(&a.to_ascii_lowercase()))
}

/// Whether a part of `path` is `.git`, or a dot-glob (`.*`, `.g*`) that may
/// match it.
fn holds_git_name(path: &str) -> bool {
    path.split('/')
        .any(|part| part == ".git" || (part.starts_with('.') && part.contains(['*', '?', '['])))
}

/// `path` with a leading `~` or `$HOME` replaced by the home folder.
fn expand(path: &str) -> PathBuf {
    let rest = ["~", "$HOME"].iter().find_map(|h| {
        path.strip_prefix(h)
            .filter(|r| r.is_empty() || r.starts_with('/'))
    });
    match (rest, dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest.trim_start_matches('/')),
        _ => path.into(),
    }
}

/// A path with `.`, `name/..`, repeated and trailing slashes removed, lexically.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    match (path.starts_with('/'), parts.join("/")) {
        (true, joined) => format!("/{joined}"),
        (false, joined) if joined.is_empty() => ".".into(),
        (false, joined) => joined,
    }
}

// ── Tests ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin(command: &str) -> Option<String> {
        Judge {
            rules: &builtin_rules(),
        }
        .script(command, 0, &[])
    }

    /// Every spelling of a refused operation: git global options, quoting,
    /// clusters, abbreviations, +refspecs, wrappers, nesting, and input the
    /// lexer cannot close.
    #[test]
    fn denies_every_spelling() {
        let deep = format!("echo {}{}", "${".repeat(100_000), "}".repeat(100_000));
        let deny = [
            deep.as_str(),
            "find . -exec find . -exec find . -exec find . -exec find . -exec git status \\; \\; \\; \\; \\;",
            "git reset --ha",
            "git reset --h",
            "git push --mi",
            "git push --de origin x",
            "git clean --fo -d",
            "git switch --di main",
            "rm --r --f ~",
            "git clean -fd -enode_modules",
            "git clean -fdx -e.env",
            "git push -f -onx origin main",
            "git restore -sSTABLE .",
            "git push --dry-run --no-dry-run --force",
            "git push -n --no-dry --force",
            "git push --dry --force",
            "sudo --user root rm -rf /",
            "sudo -Eu root git push -f",
            "env --unset X git reset --hard",
            "env -iu X git reset --hard",
            "env --chdir d git reset --hard",
            "env -S 'git reset --hard'",
            "env --split-string='git reset --hard'",
            "env -iS'git reset' --hard",
            "timeout --signal TERM 5 git reset --hard",
            "timeout --kill-after 5 10 rm -rf .",
            "nice --adjustment 5 git reset --hard",
            "stdbuf --output L git reset --hard",
            "exec -a x git reset --hard",
            "meta -ri api git reset --hard",
            "meta -Ai api exec -- git push -f",
            "bash -s api <<'EOF'\ngit -C \"$1\" reset --hard\nEOF",
            "bash --rcfile f -c 'git reset --hard'",
            "bash --init-file f -c 'git reset --hard'",
            "cat <<'EOF' |& sh\ngit reset --hard\nEOF",
            "cat <<'EOF' |\ngit reset --hard\nEOF\nsh",
            "cat <<'EOF' | (sh)\ngit reset --hard\nEOF",
            "((x<<EOF))\ngit reset --hard\nEOF",
            "echo $((1<<EOF))\ngit reset --hard\nEOF",
            "echo $(( $(git reset --hard) + 1 ))",
            "echo $((git reset --hard) | wc)",
            "true\r# ; git reset --hard",
            "echo ${x:-'}'}\ngit reset --hard\n#'",
            "echo ${x:-\\\"}; git reset --hard #\"}",
            "echo ${x:-'\"'}; git reset --hard #\"}",
            "echo \"`git -C \\\"my dir\\\" reset --hard`\"",
            "echo \"$(case x in a) git reset --hard ;; esac)\"",
            "echo \"$(case x in a) echo esac;; b) git reset --hard;; esac)\"",
            "function f { git reset --hard; }; f",
            "rm -r *",
            "rm -r .",
            "rm -r .*",
            "rm -rf .git/*",
            "rm -rf api/.*",
            "rm -rf .meta*",
            "find . -name .git -exec rm -rf {} +",
            "find . -path '*/.git/*' -delete",
            "git -C api push -f",
            "git -C api push --force origin main",
            "git push origin +main",
            "git push origin +HEAD:main",
            "git push --mirror",
            "git push --delete origin main",
            "git push origin :main",
            "\"git\" reset --hard",
            "git 'reset' --hard",
            "git -c core.x=1 reset --hard",
            "git --git-dir=.git --work-tree=. reset --hard",
            "git clean --force -d",
            "git clean -d --force",
            "git clean --force --dirs",
            "git checkout HEAD -- .",
            "git checkout -f",
            "git restore .",
            "git restore --staged --worktree .",
            "git switch -f main",
            "git branch --delete --force feature",
            "git branch -d -f feature",
            "git branch -Df feature",
            "git branch -fD feature",
            "git stash drop",
            "git stash clear",
            "rm -Rf .",
            "rm --recursive --force .",
            "rm -rf \".\"",
            "rm -rf '*'",
            "rm -rf ${HOME}",
            "rm -rf \"$HOME\"",
            "rm -rf ~/*",
            "rm -rf .*",
            "rm -rf ./.",
            "rm -rf api/..",
            "rm -rf .meta",
            "rm -rf node_modules .meta.yaml target",
            "rm -r .git",
            "rm -rf api/.git/",
            "git -C api reset --hard",
            "git -Capi reset --hard",
            "/usr/bin/git -C api branch -D x",
            "\\git -C api 'stash' clear",
            "git -c alias.nuke='reset --hard' nuke",
            "git push --forc origin main",
            "git reset --har",
            "git push -uf origin main",
            "meta exec -- git -C api push -f",
            "meta --include api exec -- git reset --hard",
            "meta -i api,web git push origin +main",
            "bash -c 'git -C api reset --hard'",
            "sh -c \"git push origin +main\"",
            "bash -lc 'cd api && git clean --force -d'",
            "eval 'git -C x reset --hard'",
            "find . -name x -exec git -C {} reset --hard \\;",
            "echo $(git -C x reset --hard)",
            "echo `git reset --hard`",
            "diff <(git reset --hard) x",
            "(git reset --hard)",
            "{ git reset --hard; }",
            "sudo -u root rm -rf /",
            "env -i FOO=1 git -C x clean -fd",
            "timeout 5 git -C x stash drop",
            "GIT_DIR=x nohup git push -f",
            "git status\ngit -C api reset --hard",
            "git status & git -C api reset --hard",
            "git status|git reset --hard",
            "git push --force-with-lease origin a\ngit push --force origin main",
            "git push --force-with-lease origin a & git push --force origin main",
            "git push --force-with-lease --force origin main",
            "git push --force-with-lease origin +main",
            "git re\\\nset --hard",
            "$'\\x67it' reset --hard",
            "cat <<'EOF' | sh\ngit -C x reset --hard\nEOF",
            "bash <<EOF\ngit reset --hard\nEOF",
            "bash <<< 'git reset --hard'",
            "git commit -m \"unterminated",
            "cat <<EOF\nno end",
            "echo $(git status",
            "echo $(echo $(echo $(echo $(echo $(git status)))))",
            "eval eval eval eval eval git status",
            "((1 \")\" <<EOF))\ngit reset --hard\nEOF",
            "((x = ')' <<EOF))\ngit reset --hard\nEOF",
            "echo $(( \")\" <<EOF ))\ngit reset --hard\nEOF",
            "(( \"))'\" )) 2>/dev/null; git reset --hard #'",
            "(( '))\"' )) 2>/dev/null; git reset --hard #\"",
            "(( $'))\\'' )) 2>/dev/null; git reset --hard #'",
            "if ((1<<EOF)); then true; fi\ngit reset --hard\nEOF",
            "while ((1<<EOF)); do break; done\ngit reset --hard\nEOF",
            "! ((1<<EOF))\ngit reset --hard\nEOF",
            "echo $((1<<2))",
            "((x = 1 << 2))",
            "if ((1<<2)); then echo ok; fi",
            "echo \"$(case x in a|esac) ;; x) git reset --hard;; esac)\"",
            "echo \"$(case x in (esac) ;; x) git reset --hard;; esac)\"",
            "echo \"$(case a in foo | esac) ;; a) git reset --hard ;; esac)\"",
            "echo \"$(ca\\\nse a in a) git reset --hard ;; esac)\"",
            "echo \"$(case x in a) echo hi ;; esac)\"",
            "case x in (a) git reset --hard ;; esac",
            "cat <<'EOF' | (true; sh)\ngit reset --hard\nEOF",
            "cat <<'EOF' | { true; sh; }\ngit reset --hard\nEOF",
            "cat <<'EOF' | bash -\ngit reset --hard\nEOF",
            "cat <<'EOF' | sh -\ngit reset --hard\nEOF",
            "cat <<'EOF' | bash +x\ngit reset --hard\nEOF",
            "bash - <<'EOF'\ngit reset --hard\nEOF",
            "bash +o posix -c 'git reset --hard'",
            "bash -c - 'git reset --hard'",
            "env -S 'git\\_reset\\_--hard'",
            "env -S '-i git reset --hard'",
            "env -S '-u HOME git reset --hard'",
            "env -S '-i' -S 'git reset --hard'",
            "env -S 'git push origin' -u +main",
            "env - git reset --hard",
            "env -P /bin git reset --hard",
            "sudo -R / git reset --hard",
            "sudo --chroot / git reset --hard",
            "sudo --command-timeout 5 git reset --hard",
            "find . -iname .GIT -exec rm -r {} +",
            "find .git -delete",
            "find .git -exec rm -rf {} +",
            "find api/.git -delete",
        ];
        let allowed: Vec<_> = deny.iter().filter(|c| builtin(c).is_none()).collect();
        assert!(allowed.is_empty(), "allowed: {allowed:#?}");
    }

    /// Ordinary work, including text that only mentions a refused command.
    #[test]
    fn allows_ordinary_commands() {
        let allow = [
            "git status",
            "git push",
            "git push origin main",
            "git push -u origin HEAD",
            "git push --force-with-lease",
            "git push --force-with-lease=main origin main",
            "git push origin feature-f",
            "git push origin feat/-f-thing",
            "git push --dry-run --force",
            "git commit -m \"$(cat <<'EOF'\nfix: don't git reset --hard or git push --force\n\nIt's fine.\nEOF\n)\"",
            "git commit -m \"never git reset --hard\"",
            "echo \"git push --force\"",
            "echo 'rm -rf .' # git reset --hard",
            "rm -rf target",
            "rm -rf node_modules",
            "rm -rf ./target build/",
            "rm -r .cache",
            "rm -rf .metadata",
            "rm -f .meta.yaml.bak",
            "rm file.txt",
            "git clean -nd",
            "git clean -f",
            "git branch -d x",
            "git branch -f topic main",
            "git checkout -b new",
            "git checkout ./src/main.rs",
            "git checkout -- src",
            "git checkout .gitignore",
            "git restore --staged .",
            "git restore src/main.rs",
            "git reset --soft HEAD~1",
            "git reset HEAD file.txt",
            "git stash push -m 'WIP'",
            "git stash pop",
            "git stash list",
            "git -C api status",
            "git -c core.pager=cat log --format='%h %s' | head",
            "grep -rf patterns.txt .",
            "cargo build --features force",
            "firm -rf .",
            "command -v git",
            "meta git status",
            "meta exec -- cargo test",
            "meta --dry-run git update",
            "git diff --stat && git push 2>&1 | tee out.log >/dev/null",
            "echo ${x:-\"a b\"} $((1 + 2))",
            "cat <<EOF\n$(date) it's\nEOF",
            "jq '.a | .b' f.json",
            "git checkout -bfix",
            "git checkout -Bfix",
            "git switch -cfix",
            "git stash -m drop",
            "git push -o :tag origin main",
            "git push -odeploy origin main",
            "echo ${x:-'\"'}",
            "echo ${x:-\\\"}",
            "echo \"${x:-'a}b'}\"",
            "f() { echo hi; }",
            "echo $((1 + 2)); ((x = y * 2)); for ((i = 0; i < 3; i++)); do echo $i; done",
            "case $x in a) echo a ;; (b) echo b ;; esac",
            "echo `case x in a) echo hi ;; esac`",
            "cat <<'EOF' > notes.md\nIt's fine to mention git reset --hard here.\nEOF",
            "sudo -u root ls",
            "nice -10 git status",
            "env -S 'git status'",
            "bash -x script.sh",
            "find src -exec rm -rf {} +",
            "timeout --foreground 5 git status",
            "sudo --list",
            "rm -rf build/*",
            "find . -name '*.o' -delete",
        ];
        let denied: Vec<_> = allow
            .iter()
            .filter_map(|c| Some((c, builtin(c)?)))
            .collect();
        assert!(denied.is_empty(), "denied: {denied:#?}");
    }

    /// Policy files merge onto the built-ins by id, and any mistake in one
    /// is an error naming the file (which denies every Bash command).
    #[test]
    fn policy_merges_by_id_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let (user, project) = (
            dir.path().join("user.toml"),
            dir.path().join("project.toml"),
        );
        let judge = |text: &str, command: &str| {
            std::fs::write(&project, text).unwrap();
            let rules =
                load_policy(&[user.clone(), project.clone()]).map_err(|e| format!("{e:#}"))?;
            Ok::<_, String>(Judge { rules: &rules }.script(command, 0, &[]))
        };
        std::fs::write(&user, "schema_version = \"2\"\n[[rules]]\nid = \"meta.git.reset_hard\"\nmessage = \"user says no\"\n").unwrap();
        let custom = "schema_version = \"2\"\n[[rules]]\nid = \"custom.tf\"\ndeny = '^terraform destroy\\b'\nmessage = \"no tf\"\n";
        assert_eq!(
            judge(custom, "terraform destroy -auto-approve"),
            Ok(Some("no tf".into()))
        );
        assert_eq!(
            judge(custom, "git -C x reset --hard"),
            Ok(Some("user says no".into()))
        );
        assert!(judge(custom, "git push --force").unwrap().is_some());
        let off =
            "schema_version = \"2\"\n[[rules]]\nid = \"meta.git.checkout_dot\"\nenabled = false\n";
        assert_eq!(judge(off, "git checkout ."), Ok(None));
        assert!(judge(off, "git reset --hard").unwrap().is_some());

        let broken = [
            ("schema_version = \"2\"\n[[rules]]\nid = \"c\"\ndeny = 'git\\s+push.*(?!-with-lease)'\nmessage = \"m\"\n", "bad deny regex"),
            ("schema_version = \"1.0\"\n[[patterns]]\nid = \"custom.x\"\n", "schema_version = \"2\""),
            ("schema_version = \"2\"\n[[rules]]\nid = \"c\"\ndeny = 'x'\nmessage = \"m\"\npriority = 1\n", "unknown field"),
            ("schema_version = \"2\"\n[[rules]]\nid = \"meta.git.force_push\"\ndeny = 'x'\n", "built in"),
            ("schema_version = \"2\"\n[[rules]]\nid = \"c\"\nenabled = false\n", "needs deny and message"),
            ("schema_version = \"2\"\n[[rules]]\nid = \"meta.git.checkout_dot\"\n[[rules]]\nid = \"meta.git.checkout_dot\"\n", "appears twice"),
            ("rules = [ not toml", "invalid guard policy"),
        ];
        for (text, error) in broken {
            let e = judge(text, "git status").unwrap_err();
            assert!(
                e.contains(&project.display().to_string()) && e.contains(error),
                "{e}"
            );
        }
    }

    /// Hook payloads the guard cannot read are denied; non-Bash tools pass.
    #[test]
    fn hook_input_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("api/.git")).unwrap();
        std::fs::create_dir_all(dir.path().join("plain")).unwrap();
        std::fs::create_dir_all(dir.path().join("sub/repo/.git")).unwrap();
        std::fs::create_dir_all(dir.path().join("other")).unwrap();
        let cwd = dir.path().display().to_string();
        let bash = |cwd: &str, command: String| {
            serde_json::json!({"tool_name": "Bash", "cwd": cwd, "tool_input": {"command": command}})
                .to_string()
        };
        let rm = |target: &str| bash(&cwd, format!("rm -r {target}"));
        let mut cases = vec![
            (r#"{"tool_name":"Bash","tool_input":{"command":"git push --force"}"#.to_string(), true),
            (r#"{"tool_name":"Bash","tool_input":{"command":"git push --force","file_path":5}}"#.into(), true),
            (r#"{"tool_name":"bash","tool_input":{"command":["bash","-lc","git push --force"]}}"#.into(), true),
            (r#"{"tool_name":"Bash","tool_input":{"command":["git","status"]}}"#.into(), false),
            (r#"{"tool_name":"Bash","tool_input":{"command":5}}"#.into(), true),
            (r#"{"tool_name":"Bash","tool_input":{}}"#.into(), true),
            (r#"{"other":"field"}"#.into(), true),
            ("not json".into(), true),
            (r#"{"tool_name":"Grep","tool_input":{"pattern":"git push --force"}}"#.into(), false),
            (rm("api"), true),
            (rm("plain"), false),
            (bash(&cwd, "cd \"$X\" && rm -rf api".into()), true),
            (bash(&cwd, "cd missing; cd sub && rm -r repo".into()), true),
            (bash(&cwd, "cd missing 2>/dev/null; cd sub && rm -rf repo".into()), true),
            (bash(&cwd, "(cd other && true) && cd sub && rm -rf repo".into()), true),
            (bash(&cwd, "(cd other && true) && cd sub && rm -rf target".into()), false),
            (bash(&cwd, "cd - && rm -r plain".into()), true),
            (bash(&cwd, "cd $(pwd)/plain && rm -r x".into()), true),
        ];
        // A Unix path can be written unquoted into a command and reached from ~.
        #[cfg(not(windows))]
        let ups = "../".repeat(dirs::home_dir().unwrap().components().count());
        #[cfg(not(windows))]
        cases.extend([
            (bash("/", format!("cd {cwd} && rm -rf api")), true),
            (bash("/", format!("cd -- {cwd}; rm -rf plain api")), true),
            (bash("/", format!("pushd {cwd} && rm -rf plain")), false),
            (bash("/", format!("(cd /) ; cd {cwd}/plain && rm -rf ../api")), true),
            (bash("/", format!("if cd {cwd}; then rm -rf api; fi")), true),
            (bash("/", format!("{{ cd {cwd}; }} && rm -rf api")), true),
            (bash("/", format!("eval cd {cwd}; rm -rf api")), true),
            (bash("/", format!("{{ cd {cwd}/sub && rm -rf repo; }}")), true),
            (bash("/", format!("rm -rf ~/{ups}{cwd}/api")), true),
            (bash("/", format!("rm -rf $HOME/{ups}{cwd}/api")), true),
            (bash("/", format!("rm -rf ${{HOME}}/{ups}{cwd}/api")), true),
            (serde_json::json!({"tool_name": "Bash", "tool_input": {"command": format!("rm -r {cwd}/api")}}).to_string(), true),
        ]);
        let wrong: Vec<_> = cases
            .iter()
            .filter(|(input, denied)| judge_hook(input).is_some() != *denied)
            .collect();
        assert!(wrong.is_empty(), "wrong: {wrong:#?}");
    }

    // ── File path sandboxing ────────────────────────────
    //
    // Tests use evaluate_file_path_with_allowed() to avoid env var races
    // when tests run in parallel. Tests use Unix-style paths and are
    // skipped on Windows where `/tmp/...` is not considered absolute.

    #[cfg(not(windows))]
    #[test]
    fn file_path_allows_within_prefix() {
        let allowed = std::env::join_paths(["/tmp/worktrees/test", "/tmp"])
            .unwrap()
            .to_string_lossy()
            .to_string();
        let allowed = allowed.as_str();
        assert!(evaluate_file_path_with_allowed(
            "Edit",
            "/tmp/worktrees/test/src/main.rs",
            allowed
        )
        .is_none());
        assert!(evaluate_file_path_with_allowed("Write", "/tmp/somefile.txt", allowed).is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_outside_prefix() {
        let allowed = "/tmp/worktrees/test";
        let result =
            evaluate_file_path_with_allowed("Edit", "/Users/matt/real-repo/src/main.rs", allowed);
        assert!(result.is_some());
        assert!(result
            .unwrap()
            .reason
            .contains("outside the allowed workspace"));
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_read_outside() {
        let allowed = "/tmp/worktrees/test";
        let result =
            evaluate_file_path_with_allowed("Read", "/Users/matt/real-repo/secrets.env", allowed);
        assert!(result.is_some());
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_multiple_prefixes() {
        let allowed = std::env::join_paths(["/tmp/worktrees/test", "/home/user/.kb", "/tmp"])
            .unwrap()
            .to_string_lossy()
            .to_string();
        let allowed = allowed.as_str();
        assert!(evaluate_file_path_with_allowed(
            "Write",
            "/home/user/.kb/workspace/task.md",
            allowed,
        )
        .is_none());
        assert!(
            evaluate_file_path_with_allowed("Edit", "/tmp/worktrees/test/code.rs", allowed)
                .is_none()
        );
        let result =
            evaluate_file_path_with_allowed("Edit", "/home/user/real-code/main.rs", allowed);
        assert!(result.is_some());
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denial_includes_tool_name() {
        let allowed = "/tmp/allowed";
        let result =
            evaluate_file_path_with_allowed("NotebookEdit", "/forbidden/notebook.ipynb", allowed)
                .unwrap();
        assert!(result.reason.contains("NotebookEdit"));
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_traversal_via_dotdot() {
        let allowed = "/tmp/worktrees/test";
        // Attempt to escape via .. in a non-existent path
        let result = evaluate_file_path_with_allowed(
            "Write",
            "/tmp/worktrees/test/nonexistent/../../etc/passwd",
            allowed,
        );
        assert!(result.is_some(), "path traversal via .. should be denied");
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_prefix_partial_match() {
        let allowed = "/tmp/safe";
        // /tmp/safevil should NOT match /tmp/safe
        let result = evaluate_file_path_with_allowed("Edit", "/tmp/safevil/malicious.sh", allowed);
        assert!(
            result.is_some(),
            "partial directory name match should be denied"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_empty_path() {
        let allowed = "/tmp/worktrees/test";
        let result = evaluate_file_path_with_allowed("Edit", "", allowed);
        assert!(result.is_some(), "empty path should be denied");
        assert!(result.unwrap().reason.contains("must be absolute"));
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_whitespace_only_path() {
        let allowed = "/tmp/worktrees/test";
        let result = evaluate_file_path_with_allowed("Write", "   ", allowed);
        assert!(result.is_some(), "whitespace-only path should be denied");
    }

    #[cfg(not(windows))]
    #[test]
    fn file_path_denies_relative_path() {
        let allowed = "/tmp/worktrees/test";
        let result = evaluate_file_path_with_allowed("Write", "../../etc/passwd", allowed);
        assert!(result.is_some(), "relative path should be denied");
        assert!(result.unwrap().reason.contains("must be absolute"));
    }

    #[cfg(not(windows))]
    #[test]
    fn resolve_path_handles_existing_paths() {
        let resolved = resolve_path("/tmp");
        assert!(resolved.starts_with('/'));
        // On macOS, /tmp -> /private/tmp
        assert!(resolved == "/tmp" || resolved == "/private/tmp");
    }

    #[cfg(not(windows))]
    #[test]
    fn resolve_path_handles_nonexistent_files() {
        let resolved = resolve_path("/tmp/nonexistent_guard_test_file.rs");
        // Should resolve parent (/tmp or /private/tmp) + filename
        assert!(resolved.ends_with("nonexistent_guard_test_file.rs"));
    }
}
