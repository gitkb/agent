#!/usr/bin/env bats

# Integration tests for `agent guard`

setup() {
    AGENT_BIN="${CARGO_TARGET_DIR:-$BATS_TEST_DIRNAME/../target}/debug/agent"

    if [ ! -f "$AGENT_BIN" ]; then
        cargo build --manifest-path "$BATS_TEST_DIRNAME/../Cargo.toml" --quiet
    fi
}

# ============ Allow (safe commands) ============

@test "guard allows git status" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git status"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows cargo build" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"cargo build"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows normal git push" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push origin main"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows git push --force-with-lease" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push --force-with-lease origin main"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows git reset --soft" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git reset --soft HEAD~1"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows rm -rf on specific directory" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf node_modules"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows git checkout branch" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git checkout main"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard allows safe compound command" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git add . && git commit -m msg && git push"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# ============ Deny (destructive commands) ============

@test "guard denies git push --force" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push --force origin main"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"permissionDecision"* ]]
    [[ "$output" == *"deny"* ]]
    [[ "$output" == *"--force-with-lease"* ]]
}

@test "guard denies git push -f" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push -f origin main"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies git reset --hard" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git reset --hard"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
    [[ "$output" == *"git reflog"* ]]
}

@test "guard denies git clean -fd" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git clean -fd"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies git clean -fdx" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git clean -fdx"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies git checkout ." {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git checkout ."}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies git checkout -- ." {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git checkout -- ."}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies rm -rf ." {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf ."}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies rm -rf /" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf /"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies rm -rf .meta" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf .meta"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

# ============ Compound commands ============

@test "guard denies destructive in compound command" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git add . && git push --force"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies second segment after semicolon" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"echo hi; git reset --hard"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

# ============ Fail closed ============

@test "guard handles empty stdin" {
    run bash -c 'echo "" | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "guard denies malformed JSON" {
    run bash -c 'echo "not json" | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies input without tool_input" {
    run bash -c 'echo '"'"'{"other":"field"}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq -r .hookSpecificOutput.permissionDecision)" = deny ]
}

@test "guard denies a Bash call without a command" {
    run bash -c 'echo '"'"'{"tool_input":{}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies every Bash call while the policy file is broken" {
    cd "$BATS_TEST_TMPDIR"
    mkdir -p .claude
    printf 'schema_version = "1.0"\n[[patterns]]\nid = "x"\n' > .claude/agent-guard.toml
    run bash -c 'echo '"'"'{"tool_input":{"command":"git status"}}'"'"' | HOME="$PWD" '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
    [[ "$output" == *"agent-guard.toml"* ]]
}

# ============ End to end through meta's hook ============

@test "meta's PreToolUse hook stops git -C api reset --hard before it destroys an unpushed commit" {
    cd "$BATS_TEST_TMPDIR"
    export HOME="$PWD" GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
    export PATH="$(dirname "$AGENT_BIN"):$PATH"
    git init -q --bare -b main r.git
    git clone -q r.git api 2>/dev/null
    (cd api && echo a > a && git add a && git commit -qm init && git push -q origin main \
        && echo c > CANARY && git add CANARY && git commit -qm CANARY)
    # The hook command `meta init skills` writes (meta_cli/src/init.rs).
    HOOK="agent --help 2>/dev/null | grep -q 'Claude Code agent toolkit' && agent guard; exit 0"
    C='git -C api reset --hard origin/main'
    out=$(printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$C" | sh -c "$HOOK")
    [[ "$out" == *'"permissionDecision":"deny"'* ]]
    [ -z "$out" ] && sh -c "$C"
    [ -f api/CANARY ]
}

# ============ JSON output structure ============

@test "guard deny output is valid JSON with correct structure" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push --force"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    # Validate JSON and check structure
    echo "$output" | python3 -c "
import sys, json
data = json.load(sys.stdin)
assert 'hookSpecificOutput' in data
hso = data['hookSpecificOutput']
assert hso['hookEventName'] == 'PreToolUse'
assert hso['permissionDecision'] == 'deny'
assert 'permissionDecisionReason' in hso
assert len(hso['permissionDecisionReason']) > 0
"
}

# ============ Pipe delimiter (bug fix) ============

@test "guard denies force push piped to tee" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git push --force origin main | tee output.log"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies reset hard piped" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git reset --hard | cat"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

# ============ Separate flags (bug fix) ============

@test "guard denies git clean -f -d (separate flags)" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git clean -f -d"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies git clean -d -f (separate flags reversed)" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git clean -d -f"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard allows git clean -f only (no -d)" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"git clean -f"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# ============ rm -rf edge cases ============

@test "guard denies rm -rf .meta.yaml" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf .meta.yaml"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

@test "guard denies rm -rf with dangerous target among safe ones" {
    run bash -c 'echo '"'"'{"tool_input":{"command":"rm -rf node_modules .meta target"}}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [[ "$output" == *"deny"* ]]
}

# ============ Full hook input format ============

@test "guard handles full hook input with extra fields" {
    run bash -c 'echo '"'"'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status","description":"check status"},"session_id":"abc123","cwd":"/tmp"}'"'"' | '"$AGENT_BIN"' guard'
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}
