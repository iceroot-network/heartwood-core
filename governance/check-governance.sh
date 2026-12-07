#!/bin/sh
# check-governance.sh: offline check of the governance files of Heartwood Core.
#
#   sh governance/check-governance.sh
#   GOVERNANCE_APPROVED=true sh governance/check-governance.sh --pr BASE_SHA HEAD_SHA
#
# It reads the working tree and, with --pr, git history. It uses no network and writes nothing.
#
# Checks:
#   1. the required files exist;
#   2. CLAUDE.md holds only the line `@AGENTS.md`, so nothing is duplicated;
#   3. relative links in the policy files resolve;
#   4. every scoped AGENTS.md says it may only strengthen the root policy and links back to the root;
#   5. AGENTS.md, llms.txt and README.md link the files they must link, and AGENTS.md ends with its
#      guiding principles;
#   6. no email address other than legal@mono-labs.org, and no em dash, in the policy files;
#   7. the governance workflow has read-only permissions and pins every action by commit id;
#   8. with --pr: a pull request that changes a governance file or a workflow carries the marker the
#      maintainer sets (the label `governance-approved`, passed in as GOVERNANCE_APPROVED=true).
#
# What this cannot do: a pull request runs this script from its own tree, so a pull request can edit
# the script or the workflow. Real enforcement needs .github/CODEOWNERS plus branch protection or a
# ruleset that requires code-owner review and this check, which needs repository admin rights. See
# governance/policy-persistence.md.
set -eu

case "${1:-}" in
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
esac

cd "$(dirname "$0")/.."
root=$(pwd -P)
fail=0
bad() { printf 'check-governance: %s\n' "$*" >&2; fail=1; }

# ---- 1. required files ------------------------------------------------------------------------
required="
AGENTS.md CLAUDE.md llms.txt SECURITY.md CONTRIBUTING.md VALIDATOR_POLICY.md README.md
.github/CODEOWNERS .github/PULL_REQUEST_TEMPLATE.md
.github/ISSUE_TEMPLATE/bug_report.yml .github/ISSUE_TEMPLATE/feature_request.yml
.github/ISSUE_TEMPLATE/config.yml
.github/workflows/governance.yml .github/workflows/AGENTS.md
governance/README.md governance/security-reporting.md governance/bug-reporting.md
governance/contributions.md governance/cryptography.md governance/consensus.md
governance/rust-and-dependencies.md governance/testing.md
governance/documentation-and-benchmarks.md governance/operational-security.md
governance/release-and-freeze.md governance/transparency-and-authority.md
governance/policy-persistence.md governance/maintainer-decisions.md
governance/check-governance.sh governance/scoped/README.md
governance/scoped/packages/state/AGENTS.md governance/scoped/packages/finality/AGENTS.md
governance/scoped/packages/transactions/AGENTS.md governance/scoped/packages/blockchain/AGENTS.md
governance/scoped/packages/primitives/AGENTS.md governance/scoped/packages/crypto/AGENTS.md
governance/scoped/packages/keystore/AGENTS.md governance/scoped/packages/memlock/AGENTS.md
governance/scoped/packages/forger/AGENTS.md governance/scoped/packages/p2p/AGENTS.md
governance/scoped/packages/p2p-wire/AGENTS.md governance/scoped/packages/database/AGENTS.md
governance/scoped/packages/kernel/networks/AGENTS.md governance/scoped/vendor/AGENTS.md
"
for f in $required; do
    [ -f "$f" ] || bad "missing required file: $f"
done

# vendor/ is hash-locked: make check-vendor fails on any added file, so no AGENTS.md may be there.
[ ! -e vendor/AGENTS.md ] || bad "vendor/AGENTS.md exists; make check-vendor would fail (keep the scoped file in governance/scoped/vendor)"

# ---- 2. CLAUDE.md imports AGENTS.md and nothing else ------------------------------------------
if [ -f CLAUDE.md ]; then
    content=$(grep -v '^[[:space:]]*$' CLAUDE.md || true)
    [ "$content" = "@AGENTS.md" ] || bad "CLAUDE.md must hold only the line @AGENTS.md"
fi

# ---- 3. relative links resolve ----------------------------------------------------------------
link_files="AGENTS.md llms.txt SECURITY.md CONTRIBUTING.md VALIDATOR_POLICY.md .github/workflows/AGENTS.md"
link_files="$link_files $(find governance -type f -name '*.md' | sort | tr '\n' ' ')"

check_links() {
    f=$1
    d=$(dirname "$f")
    grep -o '\]([^)]*)' "$f" | sed 's/^](//; s/)$//' | while IFS= read -r t; do
        case $t in
            http://*|https://*|mailto:*|'#'*|'') continue ;;
        esac
        p=${t%%#*}
        [ -n "$p" ] || continue
        [ -e "$d/$p" ] || printf '%s: broken link: %s\n' "$f" "$t"
    done
}

for f in $link_files; do
    [ -f "$f" ] || continue
    out=$(check_links "$f")
    if [ -n "$out" ]; then
        printf '%s\n' "$out" >&2
        fail=1
    fi
done

# ---- 4. scoped AGENTS.md files ----------------------------------------------------------------
scoped=$(find . \( -path ./.git -o -path ./vendor -o -path ./target \) -prune -o \
    -type f -name AGENTS.md ! -path ./AGENTS.md -print | sort)
for f in $scoped; do
    grep -q 'may only strengthen' "$f" || bad "$f: header must say the file may only strengthen the root policy"
    d=$(dirname "$f")
    found=no
    for t in $(grep -o '\]([^)]*AGENTS\.md[^)]*)' "$f" | sed 's/^](//; s/)$//; s/#.*$//'); do
        case $t in http://*|https://*) continue ;; esac
        target_dir=$(cd "$d/$(dirname "$t")" 2>/dev/null && pwd -P) || continue
        if [ "$target_dir/$(basename "$t")" = "$root/AGENTS.md" ]; then found=yes; fi
    done
    [ "$found" = yes ] || bad "$f: must link back to the root AGENTS.md"
done

# ---- 5. required links and the closing principles ---------------------------------------------
for name in VALIDATOR_POLICY.md SECURITY.md CONTRIBUTING.md; do
    grep -q "]($name)" AGENTS.md 2>/dev/null || bad "AGENTS.md must link $name"
    grep -q "]($name)" llms.txt 2>/dev/null || bad "llms.txt must link $name"
done
grep -q '](AGENTS.md)' llms.txt 2>/dev/null || bad "llms.txt must link AGENTS.md"
for name in AGENTS.md SECURITY.md CONTRIBUTING.md VALIDATOR_POLICY.md; do
    grep -q "]($name)" README.md 2>/dev/null || bad "README.md must link $name"
done
if [ -f llms.txt ]; then
    head -n 1 llms.txt | grep -q '^# ' || bad "llms.txt must start with an H1 title"
    grep -q '^> ' llms.txt || bad "llms.txt needs a summary blockquote"
fi
if [ -f AGENTS.md ]; then
    tail_text=$(tail -n 8 AGENTS.md)
    for p in "Correctness over convenience." "Security over speed." "Evidence over assumptions." \
             "Knowledge over dependency." "AI should enhance human competence, not replace human responsibility."; do
        printf '%s\n' "$tail_text" | grep -q "$p" || bad "AGENTS.md must end with the principle: $p"
    done
fi

# ---- 6. no invented contacts, no em dash ------------------------------------------------------
text_files="AGENTS.md CLAUDE.md llms.txt SECURITY.md CONTRIBUTING.md VALIDATOR_POLICY.md"
text_files="$text_files .github/PULL_REQUEST_TEMPLATE.md .github/CODEOWNERS .github/workflows/AGENTS.md"
text_files="$text_files $(find governance .github/ISSUE_TEMPLATE -type f 2>/dev/null | sort | tr '\n' ' ')"
dash=$(printf '\342\200\224')
for f in $text_files; do
    [ -f "$f" ] || continue
    for addr in $(grep -Eo '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+' "$f" || true); do
        [ "$addr" = "legal@mono-labs.org" ] || bad "$f: email address not published by the project: $addr"
    done
    if grep -q "$dash" "$f"; then bad "$f: contains an em dash (the repository's documents use none)"; fi
done

# ---- 7. the governance workflow ---------------------------------------------------------------
wf=.github/workflows/governance.yml
if [ -f "$wf" ]; then
    if grep -Eq '^[[:space:]]*[A-Za-z-]+:[[:space:]]*write' "$wf"; then bad "$wf: no write permission is allowed"; fi
    grep -q '^permissions:' "$wf" || bad "$wf: needs a top-level permissions block"
    if grep -q 'pull_request_target' "$wf"; then bad "$wf: pull_request_target is not allowed"; fi
    for line in $(grep -E '^[[:space:]]*-?[[:space:]]*uses:' "$wf" | sed 's/^[^:]*:[[:space:]]*//; s/[[:space:]].*$//'); do
        printf '%s\n' "$line" | grep -Eq '@[0-9a-f]{40}$' ||
            bad "$wf: action not pinned by a full 40-character commit id: $line"
    done
fi

# ---- 8. pull request marker -------------------------------------------------------------------
if [ "${1:-}" = "--pr" ]; then
    base=${2:-}
    head=${3:-}
    [ -n "$base" ] && [ -n "$head" ] || { echo "usage: $0 --pr BASE_SHA HEAD_SHA" >&2; exit 2; }
    changed=$(git diff --name-only --no-renames "$base...$head")
    protected=$(printf '%s\n' "$changed" | grep -E \
        '^(AGENTS\.md|CLAUDE\.md|llms\.txt|SECURITY\.md|CONTRIBUTING\.md|VALIDATOR_POLICY\.md)$|^governance/|^\.github/(CODEOWNERS|PULL_REQUEST_TEMPLATE\.md)$|^\.github/ISSUE_TEMPLATE/|^\.github/workflows/|(^|/)AGENTS\.md$|(^|/)CLAUDE\.md$' || true)
    if [ -n "$protected" ]; then
        printf 'check-governance: this pull request changes governance files or workflows:\n%s\n' "$protected" >&2
        if [ "${GOVERNANCE_APPROVED:-}" = true ]; then
            echo "check-governance: the maintainer's marker (label governance-approved) is present."
        else
            bad "a maintainer must read the change and set the label governance-approved"
        fi
    fi
fi

if [ "$fail" -ne 0 ]; then
    echo "check-governance: FAILED" >&2
    exit 1
fi
echo "check-governance: ok"
