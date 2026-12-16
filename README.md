# ProductionIdentityTrustProof — Repo28

Offline Python-standard-library identity and trust evidence verifier. Production identity, cryptographic trust, timestamp and revocation checks remain explicitly NOT VERIFIED.

## Commands

    python3 -m identitytrust preflight
    python3 -m identitytrust evaluate-live
    python3 -m identitytrust simulate-synthetic
    python3 -m identitytrust verify-audit
    python3 -m identitytrust verify-bundle
    python3 -m unittest discover -s tests -v

## Interfaces

- IdentityAssertion/1: OIDC assertion shape (issuer, subject fingerprint, audience, nonce, JWKS fingerprint, algorithm, key ID) and WebAuthn/passkey shape (RP ID, origin, challenge, credential fingerprint, user presence/verification, sign counter). Assertion TTL is limited to five minutes. Production signature verification is NOT VERIFIED.
- PrincipalFingerprintRegistry/1: fingerprints and status only. Names, email, raw credentials, passwords and private keys are rejected. No production principals are created.
- SyntheticCertificateChain/1: root -> intermediate -> leaf; pinned root, issuer fingerprint continuity, validity, status and purpose checks. Sample certificates are synthetic metadata; signature_valid is a test fixture flag, not cryptographic certificate verification.
- SyntheticTsaToken/1: evidence digest, TSA fingerprint, generation time, freshness, skew and replay checks. Signature is only a synthetic test flag.
- Asymmetric signature verifier interface: production result always NOT_VERIFIED. Synthetic test vectors exercise data shape only; no asymmetric cryptography or production keys are created.
- SyntheticRevocationStatus/1: subject fingerprint, GOOD/REVOKED/SUSPENDED/UNKNOWN, thisUpdate/nextUpdate and freshness checks. Production revocation remains NOT VERIFIED.
- Identity assurance: AAL1/AAL2/AAL3 policy; AAL2 step-up requires user verification, AAL3 requires hardware-bound assertion.
- Redacted hash-chained audit and offline evidence bundle.

## Integration

Reads Repo27 DeploymentAuthorityProof's four-role policy, Repo18 TrustAnchorProof live decision, Repo15 AuthorityProof live decision and Repo23 ReadinessProof live report. No upstream writes. Repo27 remains 4/4 distinct roles; no role is authenticated by this repository. Readiness remains L0_BLOCKED until real identity and trust-anchor evidence are independently verified and accepted by ReadinessProof.

## Current live result

BLOCK / L0_BLOCKED:
- Production identity: NOT VERIFIED.
- Trust anchors: NOT VERIFIED.
- Authenticated time: NOT VERIFIED.
- Production asymmetric signatures: NOT VERIFIED.
- Live revocation: NOT VERIFIED.
- Identity assurance: NOT VERIFIED.
- Readiness L1 foundation gaps remain open.

Synthetic fixture success never changes the live decision.

## In-person provisioning checklist — no action performed

### David (owner identity)
1. Meet an authorized identity administrator in person; verify identity under the organization's documented proofing policy. Do not send identity documents or credentials into this repository or chat.
2. Enroll a hardware-backed passkey on a device David controls, directly with the approved identity provider. Confirm the relying-party domain and account before approving enrollment.
3. Have the administrator independently confirm the public credential/key fingerprint through a second trusted channel. Record only the fingerprint, issuer, assurance level, enrollment date and revocation contact in the controlled registry.
4. Perform a supervised authentication challenge. Verify WebAuthn user verification, RP ID/origin binding, challenge freshness, and AAL2 or higher. Do not export private key material.
5. David separately reviews the exact scope and digest of any future approval request. Identity proofing is not deployment approval.

### Muse (checkpoint service identity)
1. A designated administrator establishes a distinct, non-human service identity in the approved IdP; it must not share David's account, passkey, mailbox or recovery channel.
2. Provision a hardware-backed or managed workload credential under the organization's service-identity policy. Keep private material inside the approved HSM/managed key service.
3. Independently verify the issuer, subject and public-key fingerprint, service scope, owner, expiry, rotation and revocation contacts.
4. Run a challenge-response test using a new nonce and current evidence digest. Confirm the Muse identity cannot satisfy David's owner role or deployment authorization role.
5. Record the independently verified fingerprint and evidence references only. Muse checkpoint remains MISSING until the separate AuthorityProof/ReadinessProof verifier accepts a current signed receipt.

### Trust administrator / independent witness
1. Convene a documented dual-control ceremony with at least two authorized administrators; identify the approved root CA/PKI and certificate policy before provisioning.
2. Obtain root and intermediate certificate fingerprints directly from the CA's authenticated publication or in-person ceremony. Compare fingerprints out-of-band; pin the approved root only after both administrators agree.
3. Validate certificate constraints, issuer chain, key usage, EKU/purpose, validity, algorithm policy, name constraints, rotation and revocation endpoints. Keep root private keys offline/in HSM; never paste them into chat or files.
4. Configure a separately trusted TSA and validate its certificate chain, token format, signature, nonce, accuracy, expiry and clock-skew policy. Confirm authenticated system time independently.
5. Configure authenticated CRL/OCSP responders and freshness limits. Test GOOD, REVOKED, UNKNOWN, stale and unreachable outcomes; all ambiguous cases must fail closed.
6. Have an independent witness sign the ceremony record containing public fingerprints, policy versions, timestamps, custody roles and verification results. No private key material enters this repo.

These are required future human-controlled steps, not evidence that any person, device, IdP, CA, TSA or trust anchor has been provisioned.

## Safety boundaries

No network, installation, phone, spend, signup, external identity lookup, real identity or credentials, key generation, private keys, real trust anchors, real approvals, deployment, execution, release, GitHub or remote Git. Upstream repositories are read-only. Local Git has zero commits and zero remotes.
