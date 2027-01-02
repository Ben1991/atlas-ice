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

Keep code changes minimal and focused on the cause. Avoid unrelated refactors and new dependencies unless the need and benefit are clear. For every change, check whether the README needs updating; update it when user-facing behavior, setup, configuration, security, or operating guidance changes. Update `AGENTS.md` when repository instructions, workflow expectations, or safety/security guidance change. Explain in the PR when an update to either file is not applicable.

## Local setup and verification

Run commands from the repository root. The release workflow uses the stable Go toolchain (`GOTOOLCHAIN=auto`) and Python 3; Go resolves module dependencies through the modules' `go.mod` files, and the script tests use Python's standard library. The repository does not define a separate dependency-install or integration-test target.

For Go changes, format the changed files with:

```sh
gofmt -w path/to/changed.go
```

The workflow does not define a standalone formatting check; `go vet` is the configured Go static-analysis check. The following local build commands compile the main Go modules for your host platform:

```sh
(cd brain && go build ./...)
(cd lures && go build ./...)
(cd tarpit && go build ./...)
```

Run the repository checks used by the release workflow:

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

Those upstream directories are created by the workflow's “Fetch upstream sources” step. The workflow's broader build/package checks compile amd64 and arm64 binaries; the Galah build uses cgo, a C compiler, and `gcc-aarch64-linux-gnu` for the arm64 cross-build. See [.github/workflows/release.yml](.github/workflows/release.yml) for the exact setup and full CI commands. There is no separate linter or integration-test suite; use `go vet`, the tests above, and CI's pinned upstream tests and package/build checks. If a relevant check cannot run locally, say why, identify any alternative verification, and state what remains unrun. Report exact commands and actual results.

Every code change needs relevant automated test coverage. Prefer the smallest suitable update to an existing test; add a new test only when no existing test can reasonably cover the behavior. For documentation-only changes, verify changed relative links and anchors. For security-sensitive changes, document the risk review as well as test results.

## User interface and accessibility

For UI changes, follow accessibility requirements on desktop and mobile: semantic landmarks and headings, keyboard-operable controls, visible focus, meaningful labels, sufficient contrast, and reduced-motion support where relevant.

Run local end-to-end browser checks on every affected page. Cover relevant interactions and keyboard behavior at both a small viewport (for example 390×844) and a large viewport (for example 1440×1000). Check for clipping, unintended page-level horizontal overflow, navigation problems, and regressions. Attach screenshots or a screen recording to the PR and say which pages, sizes, and interactions you checked.

## Pull requests and reviews

Open a focused PR from your fork and link the relevant issue. Explain:

- The user or security problem and its context.
- Why the change is needed, what changed, and its practical benefit.
- The intended scope and acceptance criteria.
- The exact tests and checks run, with their actual results.
- Any known limitations, unrun checks, and residual security risks.

Update the branch from the current base before requesting review. Resolve merge conflicts deliberately, inspect the final diff, and rerun relevant checks. Address every review comment with a focused fix or a concise, evidence-based explanation. Keep the discussion respectful and focused on the work. See [AGENTS.md](AGENTS.md), [SECURITY.md](SECURITY.md), and the [README](README.md) for the project-wide instructions and user-facing rules.
