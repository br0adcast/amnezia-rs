# Agent instructions for amnezia-rs

Before starting work, read `AGENTS_LOCAL.md` in this directory if it exists.
It contains additional instructions for this checkout. Keep it untracked and
do not copy its contents into committed files. If it is absent, continue with
these shared rules. Direct user instructions take priority.

## Language and authorship

All repository content must be in English, including documentation, plans,
source code, comments, tests, identifiers, agent instructions, commit messages,
and default user-facing text. Explicit localization resources for other
languages are the exception. Reply in the language the user is using unless
they explicitly request another language.
All public GitHub content, including issue and pull request titles, descriptions,
and comments, must be written in English.
Do not add model coauthorship trailers, assistant signatures, or session links.
Keep repository-language requirements in `AGENTS.md`; other documents should
not repeat them. `CLAUDE.md` refers to this file as the source of rules.

## Before every GitHub push

Review the exact outgoing files and commit range for secrets and private data.
Use Betterleaks with redacted output, then manually inspect fixtures,
configuration, logs, generated files, archives, personal paths, addresses,
author/committer identities, and commit messages.

Follow [the privacy-check procedure](docs/private-data-check.md). Resolve every
finding; do not suppress entire test directories or treat a nonzero scan as
success. Keep raw reports outside the repository. Never run Betterleaks with
`--validate`, `--analyze`, `--validation`, or the `validate` subcommand, never
send candidate secrets to external validation services, and never print their
values. Test keys must have reviewed provenance and must never grant access to
a real account or service. Preserve intentionally published provenance/risk
warnings and owner-supplied public donation addresses (such as those in
`README.md`); they are public project disclosures, not private credentials.

Stop publication for unexplained findings. Real credentials require revocation
or rotation; deleting a file does not remove its historical copies. Do not
rewrite shared history. Running a scan does not authorize a push.

## Fix causes with explicit semantics

Fix the underlying cause with a mechanism that states the intended behavior.
Do not choose an indirect workaround only to avoid changing the responsible
component or extending its protocol. Do not reuse unrelated commands or
protocol messages as implicit control signals. Do not hide missing behavior
behind arbitrary delays, misleading progress, or silent fallback. Design wire
compatibility and UAPI behavior explicitly against upstream `amneziawg-go` and
test it. Never weaken authentication, cookie verification, rate limiting, or
config validation.

## Issues and pull requests

Open an issue for bugs, features, and work that needs discussion or tracking,
after checking open and closed issues for duplicates and related work. A small
self-contained documentation fix may go straight to a pull request. Keep each
pull request focused on one task and link its issue with `Fixes #N` when
merging it should close the issue.

Write issues and pull requests in readable Markdown with short paragraphs and
descriptive headings: Problem, Expected behavior, and Acceptance criteria for an
issue; Change and Validation for a pull request. Use checkboxes for concrete
verification steps, inline code for identifiers, and fenced blocks for multiline
examples. State priority, evidence status, and dependencies when relevant. Keep
pending CI visibly separate from completed checks, scale the structure to the
change, and avoid empty template sections. Keep the title and description in
line with the final scope.

## Preserve the working environment

Stage only explicit task paths. Preserve unrelated work and user files.
Do not modify host network interfaces, host WireGuard/AmneziaWG configurations,
personal keys, or running tunnels outside isolated test namespaces. Run
interop, soak, and benchmark harnesses inside isolated namespaces (`unshare`).
Keep the UAPI socket directory `/var/run/amneziawg/<iface>.sock` unchanged for
`awg` CLI compatibility.
Maintain the pure-Rust dependency invariant in `Cargo.toml` and `Cargo.lock`
(no C/C++ crate dependencies or `cc` build scripts; the only non-Rust code is
pregenerated BoringSSL assembly in `src/crypto/stitched/` assembled via
`core::arch::global_asm!`).
Report checks honestly; a successful formatting check must have empty output.

## Skill and agent artifacts

Keep skill and agent working artifacts local unless the user explicitly asks
for their inclusion in version control. This includes generated plans, session
notes, progress journals, review transcripts, intermediate reports, knowledge
graphs, caches, and temporary exports, regardless of which tool creates them.
Use ignored directories such as `.agent-work/`, `.superpowers/`,
`docs/superpowers/`, `.gstack/`, or `graphify-out/`; add a narrow ignore rule
before using another output directory. Do not force-add ignored artifacts or
follow a skill's default commit/publish step without that explicit request.

This does not exclude requested product changes or maintained project
documentation such as README, architecture, protocol, and contributor guides.
Inspect the staged paths before committing. Ignore rules do not untrack existing
files: preserve already tracked documents unless their removal or migration is
explicitly requested.

## Performance experiments

Keep raw benchmark outputs, run manifests, logs, profiles, experiment reports,
one-off comparison patches, and experiment-only tests or prototypes local unless
the user explicitly requests their inclusion in version control. Do not publish
an entire experiment or dataset as part of an implementation PR. Use ignored
local directories such as `docs/performance/` for this evidence and review any
requested publication under the privacy rules above.

Record experiment conclusions in the relevant issue by default. Add conclusions
or dated experiment reports to repository documentation only when explicitly
requested. Reusable measurement tools and normal product regression tests may
be maintained in the repository; keep their usage and contracts separate from
particular experiment results. Do not remove meaningful regression coverage when
moving experimental evidence out of the tracked tree.

## Before preparing a release

Before preparing a release, ask the user about all items that may need to be
carried over into repository documentation (such as updated benchmark results,
binary sizes, behavior changes, or conclusions recorded in issues and local
artifacts), and update the documentation with those items only after the user
agrees.
