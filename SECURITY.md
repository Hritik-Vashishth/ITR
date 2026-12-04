# Security policy

ITR transports reviewed text; it is not a secret store, encrypted messenger, or command execution framework. Never send credentials or confidential data without independent authorization. Use a dedicated private issue and least-privilege GitHub credentials. Base64 is reversible and SHA-256 alone is not sender authentication.

Report suspected vulnerabilities privately using GitHub private vulnerability reporting if enabled, or request a private contact channel from the maintainer without disclosing exploit details in a public issue. Do not include real tokens or sensitive reports. Use synthetic reproductions.

The v0.2 candidate blocks recognized secret patterns and control characters, requires an explicit issue allowlist, verifies readback identity, and rechecks visibility. Screening is incomplete by design and cannot guarantee absence of secrets. Visibility changes can expose historical comments. A failed post or verification may leave a comment behind; inspect before retrying. No automatic incoming command execution is supported.
