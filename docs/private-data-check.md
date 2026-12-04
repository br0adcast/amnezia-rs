# Pre-publication private-data check

Run this procedure before every GitHub push (including the initial push) to verify that no credentials, private keys, real tunnel endpoints, personal filesystem paths, or unintended author metadata leave the local machine.

> **Public disclosures are not private credentials:** Intentionally published provenance/risk warnings and owner-supplied public donation addresses (such as those in `README.md` under *Provenance and disclaimer* and *Supporting the project*) must be preserved intact. Still verify that no real private keys, API tokens, or non-public addresses were added.

## Hard rules

1. **Offline only.** Never pass `--validation`, `--validation-*`, `--validate`, `--analyze`, or use the `betterleaks validate` subcommand. Never send candidate secrets to external validation services.
2. **Always redact output.** Always pass `--redact=100` (or `--redact`) to Betterleaks. Never print raw candidate values into terminals, issues, PRs, or logs.
3. **Keep raw reports outside the repository.** Write Betterleaks output into a `chmod 700` temporary directory created outside the repository, and delete it when the check is finished.
4. **Resolve every finding.** Never suppress entire directories (such as `tests/`, `src/`, or `docs/`), and never treat a non-zero Betterleaks exit code as passing without inspecting and resolving every finding.
5. **Verified binary.** Use an official Betterleaks release (`>= 1.10.1`, verified via SHA-256 checksum).

## 1. Automated offline Betterleaks scans

Create an isolated report directory outside the repository first:

```sh
REPORT_DIR="$(mktemp -d)"
chmod 700 "$REPORT_DIR"
```

### A. Clean tracked snapshot (`git archive` / `dir`)

Scanning an extracted `git archive` snapshot checks every tracked file without mixing in local gitignored directories (`target/`, `dist/`, `third_party/`, `docs/performance/`, `.superpowers/`, `AGENTS_LOCAL.md`):

```sh
mkdir -p "$REPORT_DIR/snapshot"
git archive HEAD | tar -x -C "$REPORT_DIR/snapshot"
betterleaks dir \
  -c .betterleaks.toml \
  --no-banner --no-color --redact=100 \
  -f json -r "$REPORT_DIR/dir-snapshot.json" \
  "$REPORT_DIR/snapshot"
```

### B. Staged diff (before committing)

```sh
betterleaks git --staged \
  -c .betterleaks.toml \
  --no-banner --no-color --redact=100 \
  -f json -r "$REPORT_DIR/git-staged.json" \
  .
```

### C. Commit history and outgoing range (before pushing)

Check the full local history on initial publication, or the outgoing commit range before subsequent pushes:

```sh
# Full repository history (initial publication / thorough audit)
betterleaks git \
  -c .betterleaks.toml \
  --no-banner --no-color --redact=100 \
  --log-opts="--all" \
  -f json -r "$REPORT_DIR/git-all.json" \
  .

# Outgoing commits only (incremental push)
betterleaks git \
  -c .betterleaks.toml \
  --no-banner --no-color --redact=100 \
  --log-opts="origin/main..HEAD" \
  -f json -r "$REPORT_DIR/git-outgoing.json" \
  .
```

### D. Optional release archive / `dist/` scan

`betterleaks dir` descends into nested archives up to `--max-archive-depth 8` by default. Before publishing release binaries or container tarballs, scan `dist/`:

```sh
betterleaks dir \
  -c .betterleaks.toml \
  --no-banner --no-color --redact=100 \
  -f json -r "$REPORT_DIR/dir-dist.json" \
  dist/
```

Passing `-c .betterleaks.toml` loads the repository's audited [`.betterleaks.toml`](../.betterleaks.toml), which extends the default rule set (`useDefault = true`) with narrow `condition = "AND"` + `regexTarget = "match"` rules covering only the reviewed synthetic/RFC test vectors that must stay byte-verbatim for golden/import parity (`tools/golden/gen.go`, `tests/golden/vectors/{hdrprot,transport_0,transport_1,transport_2}.json`, and `tests/fixtures/import/{export.json,profile.conf}`). Any other candidate secret—even on another line in those same files—still fails the scan.

Inspect any non-empty JSON report without printing unredacted lines (every secret field is redacted by `--redact=100`). Confirm whether each finding is a real secret or a reviewed synthetic/RFC 7748 test vector:
- **Never** ignore entire directories (`tests/`, `src/`, etc.) or treat a non-zero exit code as passing blindly.
- If a test vector with documented synthetic/RFC provenance triggers `generic-api-key`, verify its provenance line-by-line (e.g., byte-sequence `000102...`, `a0b1c2...`, or RFC 7748 test scalars) and either construct unit-test keys programmatically or add a narrow `condition = "AND"` + `regexTarget = "match"` entry to `.betterleaks.toml` (or an inline `betterleaks:allow` comment where supported) rather than disabling rules globally.
- Resolve **every** unexplained or real finding before committing or pushing.

Clean up when done:

```sh
rm -rf "$REPORT_DIR"
```

## 2. Manual review checklist

Automated scanners catch known token formats and high-entropy strings; manual review catches host context that regexes cannot classify. Check every item below across the outgoing commit range and tracked files:

- [ ] **Private keys & tunnel fixtures:** Every key in `tests/`, `tools/golden/`, and `tools/import-fixtures/` has reviewed synthetic or RFC 7748 test-only provenance and grants access to zero real tunnels, servers, or accounts.
- [ ] **Endpoints, IPs & hostnames:** Documentation, scripts, and tests use only RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), RFC 1918, loopback, or `*.example.com` placeholder examples — no production VPN IPs, personal domains, hardware serials, or private router details.
- [ ] **Personal paths & local identifiers:** No personal home paths, scratch tool directories, local machine hostnames, or unintended usernames in tracked source, docs, workflows, or commit messages.
- [ ] **Git author & committer metadata:** Inspect `git log --format='%H %an <%ae> | %cn <%ce>'` (or `origin/main..HEAD`) to confirm only the intended public author/committer name and GitHub `noreply` email appear.
- [ ] **Untracked local boundaries:** `AGENTS_LOCAL.md`, `third_party/`, `docs/performance/`, `.superpowers/`, `target/`, `dist/`, and `docker/*.tar` remain untracked and excluded by `.gitignore`.
- [ ] **Release notices & license files:** `THIRD-PARTY-NOTICES` (`bash tools/release/notices.sh --check`) and `LICENSE` accurately match `Cargo.lock` without leaking local filesystem paths.

## 3. If a secret was committed or already pushed

- **Unpublished local commit:** If a real secret was ever committed locally and has **not** been pushed, immediately rotate/revoke it if it belonged to any real service, then rewrite or squash the unpublished local commit (`git commit --amend` or `git rebase -i`) before pushing, and re-run both `betterleaks git --log-opts="--all"` and `betterleaks dir`.
- **Already pushed:** Deleting a file in a follow-up commit does **not** remove it from Git history, and force-pushing does not erase server-side copies (GitHub pull-request refs, event logs, forks, or caches). **Revoke and rotate the exposed credential immediately.** Do not rewrite shared public history unless maintainers explicitly coordinate a history purge.
