# Repository instructions for coding agents

## Read the project guidance first

At the start of every task, read `SECURITY.md` and `CONTRIBUTING.md`, then read the relevant parts of `README.md` and `docs/manual/`. Apply all of these instructions together. If guidance conflicts, preserve safety and security boundaries and explain the conflict before making a risky change.

## Security and privacy

- Keep all work defensive. Never hack back, scan third-party systems, add payload delivery, or relay attacker actions.
- Treat all attacker-controlled input as untrusted. It may be recorded or simulated, but must never execute on the host.
- Preserve the read-only, unprivileged runtime boundaries. Do not broaden privileges, host access, or network reach without a clear, reviewed need.
- Treat IP addresses, credentials, sessions, and honeypot logs as sensitive personal data. Use synthetic values in tests and evidence; do not expose real values in code, fixtures, logs, screenshots, or PR discussion.
- Review every proposed change for security risks that could make the honeypot more dangerous or enable abuse. Consider isolation, privilege boundaries, attacker input, network behavior, data exposure, and execution or relay paths. Fix material risks before merge and document the assessment and any residual risk in the PR. Tests do not replace this review.

See the README [House Rules](README.md#house-rules), [security notes](docs/manual/settings.md#security-notes), and [installation requirements](docs/manual/install.md#requirements).

## Make focused changes

- Understand the existing implementation, tests, and conventions before editing. Fix the cause with the smallest focused change that meets the requirement.
- Avoid unrelated refactors, generated files, and new dependencies unless they are needed and their value is explained.
- For every change, check whether `README.md` needs an update and update it when user-facing behavior, setup, configuration, security, or operating guidance changes. Update `AGENTS.md` when repository instructions, workflow expectations, or safety/security guidance change. Explain in the PR when an update to either file is not applicable.
- Keep documentation and behavior consistent across `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, the README, and the manual.

## Tests and verification

- Every code change needs relevant automated test coverage. Prefer the smallest suitable update to an existing test; add a new test only when no existing test can reasonably cover the behavior.
- Run the relevant tests locally before requesting review. Report exact commands and actual results; never say a test passed unless it ran successfully.
- If a relevant test cannot run, explain why, identify the best available alternative, and state clearly what remains untested.
- For documentation-only changes, check changed relative links and anchors. Do not add code tests that do not exercise code.

## User interface changes

- Apply accessibility requirements on desktop and mobile: semantic structure, keyboard operation, visible focus, meaningful labels, adequate contrast, and reduced-motion support where relevant.
- Run local end-to-end browser checks on every affected page. Verify relevant interactions and keyboard use where applicable at a small screen (for example 390×844) and a large screen (for example 1440×1000).
- Check for clipping, unintended page-level horizontal overflow, broken navigation, and layout regressions. Attach screenshots or a screen recording to the PR and state what was covered.

## Pull requests and review

- Link the issue and explain the problem, context, reason for the change, implementation, and practical user or security benefit.
- List acceptance criteria, exact tests and checks with their results, and any limitations or residual security risks.
- Address every review comment with a focused fix or a concise, evidence-based explanation. Keep discussion respectful and about the code; do not respond with personal or retaliatory remarks.
- Before requesting review, update the branch from the current base, resolve conflicts carefully, inspect the final diff, and rerun relevant checks.
