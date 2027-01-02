# Security Policy

## Supported versions

The latest published ATLAS//ICE release is the supported version for security fixes. Older releases may not receive fixes. Update to the latest release before reporting when practical, and include the affected version or commit and whether the issue also reproduces on the latest release.

## Report a vulnerability privately

Do not publish unpatched vulnerability details, proof-of-concept payloads, credentials, or real honeypot logs in a public issue or pull request.

GitHub private vulnerability reporting is currently disabled for this repository. Do not post technical details in a public issue. Contact the maintainer through GitHub with a non-sensitive request for a private reporting channel, and share the report only after the maintainer provides one. If private reporting is enabled later, use **Report a vulnerability** from the repository's [Security tab](https://github.com/canardu1/atlas-ice/security).

Include, where safe:

- The affected release or commit and component.
- A concise description of the security impact and conditions required.
- Minimal, safe reproduction steps using a system you control.
- Relevant configuration and environment details, with secrets and personal data removed.
- A mitigation or patch idea, if you have one.

Do not test against systems you do not own or have explicit permission to assess. Redact attacker IP addresses, passwords, tokens, session data, and other personal data. Use synthetic examples wherever possible.

## Coordinated disclosure

Please allow the maintainer to investigate and prepare a fix before publishing technical details. Keep follow-up communication in the private channel. The project does not promise a fixed acknowledgement or remediation timeline; the maintainer should share progress when practical and coordinate a disclosure date with the reporter.

## Security boundaries and limitations

ATLAS//ICE is intended for defense only. It must not hack back, scan third-party systems, or deliver payloads. Attacker-controlled input is recorded or simulated and must not be executed on the host. The traps are designed to run without root on a read-only system; preserve these boundaries when reporting or fixing a vulnerability.

A honeypot is deliberately exposed to hostile traffic. Follow the README's advice to run it on a separate server or isolated network with no important services or data. Isolation reduces risk but does not eliminate it. Honeypot logs contain personal data and must be kept private.

The README states that ATLAS//ICE has not had an independent external security assessment. This policy and the project's safeguards do not constitute a security guarantee.

For additional context, see the README [House Rules](README.md#house-rules), the manual's [security notes](docs/manual/settings.md#security-notes), [installation requirements](docs/manual/install.md#requirements), and [Dashboard API documentation, including authentication and the read-only token](docs/manual/api.md).
