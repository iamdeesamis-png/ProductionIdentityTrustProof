# Security boundaries

- Offline Python standard library only; no network, subprocess, shell execution, eval or dynamic imports.
- Exactly 28 upstream repositories are read-only; before/after manifest digests are compared.
- No real identity, credential, passkey, private key, certificate, root, TSA, revocation responder or approval is created.
- Fingerprint-only registry rejects PII and secret-like fields.
- OIDC/WebAuthn/passkey structures are schema/shape checks only; no live IdP, JWKS retrieval, RP authenticator verification or signature validation.
- Certificate-chain fixtures use explicit synthetic validity/issuer flags; they do not verify X.509 signatures or create production trust.
- TSA and revocation fixtures use explicit synthetic booleans; no production TSA, CRL or OCSP signature is verified.
- Asymmetric signature interface returns NOT_VERIFIED; synthetic vectors are not production cryptography.
- AAL2/AAL3 are policy labels in this test harness, not certification of real authenticator assurance.
- Audit records whitelist metadata and hash-chain local entries; no private material is logged.
- Live identity, trust anchors, authenticated time, signatures, revocation and assurance remain NOT VERIFIED.
- All deployment/execution/release flags remain false.
