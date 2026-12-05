# Security policy

fourfold is a **0.x preview**: unaudited, format not frozen. Do not rely on it as the only protection of anything.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository
(private security advisory). Include the version or commit, what breaks, and a minimal reproduction if you have
one. We aim to acknowledge within 72 hours.

In scope: anything that lets an attacker read, forge or tamper with fourfold files or signatures with less work
than breaking *all* layers; side channels on secret data; parsing bugs on malicious input; memory hygiene failures
of secret keys; misuse of the component crates.

A break of a single component in isolation (for example a new attack on HQC) is a public research question rather
than a fourfold vulnerability — open an issue or discussion, it is exactly what the design is meant to absorb.
