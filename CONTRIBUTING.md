# Contributing to ATLAS//ICE

Thanks for helping improve ATLAS//ICE. Keep contributions focused, defensive, and easy to review.

## Before changing code

Read `AGENTS.md` and `SECURITY.md`, then read the relevant implementation, existing tests, README, and manual pages. Follow the project's defense-only and privacy rules: never hack back, scan third-party systems, deliver payloads, or execute attacker-controlled input. Preserve the read-only and unprivileged runtime boundaries, and use synthetic data in tests and examples.

The main areas are:

- `brain/`: dashboard and application logic.
- `lures/` and `tarpit/`: decoy services.
- `scripts/` and `install.sh`: installer and supporting scripts.
- `docs/manual/`: user and operator documentation.
- `patches/`, `config/`, and `systemd/`: upstream patches and runtime configuration.

Keep code changes minimal and focused on the cause. Avoid unrelated refactors and new dependencies unless the need and benefit are clear. For every change, check whether the README needs updating; update it when user-facing behavior, setup, configuration, security, or operating guidance changes. Update `AGENTS.md` when repository instructions, workflow expectations, or safety/security guidance change, and explain in the PR when either update is not applicable. Keep user-facing documentation current when behavior, configuration, or operational guidance changes.

## Local setup and verification

The release workflow uses the stable Go toolchain (`GOTOOLCHAIN=auto`) and Python 3. It installs no separate project dependencies for the repository's Go and Python checks. Use the repository root as the working directory. For Go source changes, format the changed files with `gofmt -w path/to/file.go`; the workflow does not define a separate formatting command. `go vet` is the configured Go static-analysis check.

Run the project checks from the release workflow:

```sh
(cd brain && go vet ./... && go test ./...)
(cd lures && go vet ./... && go test ./...)
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The release workflow also tests pinned upstream components after checking out the exact versions in `versions.env` and applying repository patches:

```sh
(cd upstream/beelzebub && go test ./internal/plugins/ ./internal/protocols/strategies/SSH/ ./internal/protocols/strategies/TELNET/)
(cd upstream/galah && CGO_ENABLED=1 go test -run Atlas ./internal/server/ ./pkg/llm/)
```

There is no separate integration-test target in the repository. These pinned upstream tests and the release workflow's cross-platform build/package checks are the current broader CI verification. Reproduce their setup and full build steps from [.github/workflows/release.yml](.github/workflows/release.yml); the Galah package build needs a C compiler and, for arm64 cross-builds, `gcc-aarch64-linux-gnu`. No standalone formatter or lint command is configured beyond `gofmt` and `go vet`.

## Tests

Every code change must have relevant automated test coverage. Prefer extending or updating the smallest suitable existing test. Add a new test only when no existing test can reasonably cover the behavior. Run relevant tests locally before requesting review.

The release workflow currently runs these project checks:

```sh
(cd brain && go vet ./... && go test ./...)
(cd lures && go vet ./... && go test ./...)
python3 -m unittest discover -s scripts -p 'test_*.py'
```

Pull requests also run the release workflow's pinned upstream tests and package/build checks. See [the workflow](.github/workflows/release.yml) for the current full CI commands. If a relevant check cannot run locally, state why, identify any alternative verification, and clearly mark the check as unrun. Report exact commands and actual results; do not claim a check passed if it did not run.

For documentation-only changes, verify changed relative links and anchors. For security-sensitive changes, document the risk review as well as test results.

## User interface and accessibility

For UI changes, follow accessibility requirements on desktop and mobile: semantic landmarks and headings, keyboard-operable controls, visible focus, meaningful labels, sufficient contrast, and reduced-motion support where relevant.

Run local end-to-end browser checks on every affected page. Cover relevant interactions and keyboard behavior at both a small viewport (for example 390×844) and a large viewport (for example 1440×1000). Check for clipping, unintended page-level horizontal overflow, navigation problems, and regressions. Attach screenshots or a screen recording to the PR and say which pages, sizes, and interactions you checked.

## Pull requests

Open a focused PR from your fork and link the relevant issue. Explain:

- The user or security problem and its context.
- Why the change is needed, what changed, and its practical benefit.
- The intended scope and acceptance criteria.
- The exact tests and checks run, with their actual results.
- Any known limitations, unrun checks, and residual security risks.

Update the branch from the current base before requesting review. Resolve merge conflicts deliberately, inspect the final diff, and rerun relevant checks. Address every review comment with a focused fix or a concise, evidence-based explanation. Keep the discussion respectful and focused on the work.
