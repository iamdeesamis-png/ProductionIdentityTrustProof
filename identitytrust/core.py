from __future__ import annotations
import hashlib,hmac,json,re
from pathlib import Path
from typing import Any
ROOT=Path.home()/"work"
UPSTREAMS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof","ContinuityProof","RecoveryProof","AcceptanceProof","ReadinessProof","FoundationProof","SystemProof","DeploymentProof","DeploymentAuthorityProof")
HEX=re.compile(r"^[0-9a-f]{64}$")
ROLES=("owner","change_manager","security","deployment_authorization")
def canon(x:Any)->bytes:return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def sha(b:bytes)->str:return hashlib.sha256(b).hexdigest()
def objhash(x)->str:return sha(canon(x))
def filehash(p:Path)->str:return sha(p.read_bytes())
def readj(p:Path)->dict:
 try:
  x=json.loads(p.read_text());return x if isinstance(x,dict) else {}
 except Exception:return {}
def valid_fp(x):return isinstance(x,str) and bool(HEX.fullmatch(x))
def is_int(x):return isinstance(x,int) and not isinstance(x,bool)
def upstream_preflight(base:Path=ROOT)->dict:
 rows=[]
 for name in UPSTREAMS:
  p=base/name;mf=p/"MANIFEST.sha256";errors=[]
  if not mf.is_file():errors=["MANIFEST_MISSING"]
  else:
   for i,line in enumerate(mf.read_text().splitlines(),1):
    if not line.strip():continue
    m=re.match(r"^([0-9a-fA-F]{64})\s+(.+)$",line)
    if not m:errors.append(f"LINE_{i}_MALFORMED");continue
    rel=m.group(2).strip().lstrip("*");q=(p/rel).resolve()
    try:q.relative_to(p.resolve())
    except ValueError:errors.append("PATH_ESCAPE");continue
    if not q.is_file():errors.append("FILE_MISSING:"+rel)
    elif filehash(q)!=m.group(1).lower():errors.append("HASH_MISMATCH:"+rel)
  rows.append({"repository":name,"valid":not errors,"errors":errors,"manifest_sha256":filehash(mf) if mf.is_file() else None})
 return {"count":len(rows),"valid":len(rows)==28 and all(x["valid"] for x in rows),"repositories":rows}
def identity_shape(assertion:dict,now:int)->list[str]:
 e=[];provider=assertion.get("provider")
 if assertion.get("schema")!="IdentityAssertion/1":e.append("ASSERTION_SCHEMA_INVALID")
 if provider not in ("oidc","webauthn","passkey"):e.append("IDENTITY_PROVIDER_INVALID")
 for k in ("issuer","subject_fingerprint","audience","challenge","issued_at","expires_at","assurance_level","signature"):
  if k not in assertion:e.append("ASSERTION_FIELD_MISSING:"+k)
 if not valid_fp(assertion.get("subject_fingerprint")):e.append("SUBJECT_FINGERPRINT_INVALID")
 if not valid_fp(assertion.get("signature")):e.append("ASSERTION_SIGNATURE_SHAPE_INVALID")
 if not is_int(assertion.get("issued_at")) or not is_int(assertion.get("expires_at")) or assertion.get("expires_at",0)<=assertion.get("issued_at",0):e.append("ASSERTION_TIME_INVALID")
 else:
  if assertion["issued_at"]>now:e.append("ASSERTION_FROM_FUTURE")
  if now>assertion["expires_at"]:e.append("ASSERTION_EXPIRED")
  if assertion["expires_at"]-assertion["issued_at"]>300:e.append("ASSERTION_TTL_EXCEEDS_5_MINUTES")
 if provider=="oidc":
  for k in ("issuer","subject","audience","nonce","jwks_fingerprint","alg","kid"):
   if not isinstance(assertion.get(k),str) or not assertion[k]:e.append("OIDC_FIELD_MISSING:"+k)
  if assertion.get("alg") not in ("RS256","ES256","EdDSA"):e.append("OIDC_ALGORITHM_NOT_ALLOWED")
 if provider in ("webauthn","passkey"):
  for k in ("rp_id","origin","credential_id_fingerprint","challenge","user_present","user_verified","sign_count"):
   if k not in assertion:e.append("WEBAUTHN_FIELD_MISSING:"+k)
  if assertion.get("user_present") is not True or assertion.get("user_verified") is not True:e.append("WEBAUTHN_USER_VERIFICATION_REQUIRED")
  if not isinstance(assertion.get("sign_count"),int) or assertion.get("sign_count",0)<0:e.append("WEBAUTHN_COUNTER_INVALID")
 return list(dict.fromkeys(e))
def verify_identity_signature(assertion:dict,trust:dict)->dict:
 # Interface only. No OIDC JWKS fetch, WebAuthn authenticator verification, private key, or production verifier.
 return {"status":"NOT_VERIFIED","verified":False,"reason":"Production OIDC/WebAuthn cryptographic verifier and trusted issuer keys are not provisioned.","synthetic_adapter_available":True}
def principal_registry_check(registry:dict)->dict:
 errors=[];seen=set()
 if registry.get("schema")!="PrincipalFingerprintRegistry/1":errors.append("REGISTRY_SCHEMA_INVALID")
 for p in registry.get("principals",[]):
  fp=p.get("principal_fingerprint")
  if not valid_fp(fp):errors.append("PRINCIPAL_FINGERPRINT_INVALID")
  if fp in seen:errors.append("DUPLICATE_PRINCIPAL_FINGERPRINT")
  seen.add(fp)
  if any(k in p for k in ("email","name","password","secret","private_key","credential")):errors.append("PII_OR_SECRET_FIELD_PRESENT")
  if p.get("status") not in ("ACTIVE","REVOKED","SUSPENDED"):errors.append("PRINCIPAL_STATUS_INVALID")
 return {"valid":not errors,"count":len(seen),"errors":errors}
def verify_cert_chain(chain:dict,now:int,expected_purpose:str)->dict:
 errors=[]
 if chain.get("schema")!="SyntheticCertificateChain/1":errors.append("CERT_CHAIN_SCHEMA_INVALID")
 certs=chain.get("certificates",[])
 if len(certs)!=3:errors.append("CERT_CHAIN_LENGTH_INVALID")
 roles=("root","intermediate","leaf")
 for i,c in enumerate(certs[:3]):
  if c.get("role")!=roles[i]:errors.append("CERT_ROLE_ORDER_INVALID")
  if not valid_fp(c.get("fingerprint")):errors.append("CERT_FINGERPRINT_INVALID")
  if not is_int(c.get("not_before")) or not is_int(c.get("not_after")) or c.get("not_after",0)<=c.get("not_before",0):errors.append("CERT_VALIDITY_INVALID")
  else:
   if now<c["not_before"]:errors.append("CERT_NOT_YET_VALID")
   if now>c["not_after"]:errors.append("CERT_EXPIRED:"+roles[i])
  if c.get("status")!="ACTIVE":errors.append("CERT_STATUS_NOT_ACTIVE:"+roles[i])
  if i and c.get("issuer_fingerprint")!=certs[i-1].get("fingerprint"):errors.append("CERT_CHAIN_BROKEN:"+roles[i])
  if c.get("signature_valid") is not True:errors.append("CERT_SIGNATURE_NOT_VERIFIED:"+roles[i])
 if certs and certs[0].get("pinned_root") is not True:errors.append("ROOT_NOT_PINNED")
 if certs and expected_purpose not in certs[-1].get("purposes",[]):errors.append("CERT_PURPOSE_MISMATCH")
 return {"valid":not errors,"errors":errors,"synthetic_only":True,"production_trust_established":False}
def verify_tsa(token:dict,now:int,max_age:int=300,max_skew:int=60)->dict:
 errors=[]
 if token.get("schema")!="SyntheticTsaToken/1":errors.append("TSA_SCHEMA_INVALID")
 if not valid_fp(token.get("tsa_fingerprint")):errors.append("TSA_FINGERPRINT_INVALID")
 if not valid_fp(token.get("evidence_digest")):errors.append("TSA_EVIDENCE_DIGEST_INVALID")
 if not is_int(token.get("gen_time")):errors.append("TSA_TIME_INVALID")
 else:
  if token["gen_time"]>now+max_skew:errors.append("TSA_CLOCK_SKEW_EXCEEDED")
  if now-token["gen_time"]>max_age:errors.append("TSA_TOKEN_STALE")
 if token.get("signature_valid") is not True:errors.append("TSA_SIGNATURE_NOT_VERIFIED")
 if token.get("nonce_replayed") is True:errors.append("TSA_NONCE_REPLAYED")
 return {"valid":not errors,"errors":errors,"synthetic_only":True,"authenticated_time_established":False}
def verify_asymmetric_signature(record:dict)->dict:
 # Production interface deliberately unimplemented; test vectors use no real asymmetric cryptography.
 return {"status":"NOT_VERIFIED","verified":False,"reason":"No production asymmetric verifier, key custody or trusted certificate chain is configured.","synthetic_vector_supported":True}
def verify_revocation(record:dict,now:int,max_age:int=300)->dict:
 e=[]
 if record.get("schema")!="SyntheticRevocationStatus/1":e.append("REVOCATION_SCHEMA_INVALID")
 if not valid_fp(record.get("subject_fingerprint")):e.append("REVOCATION_SUBJECT_FINGERPRINT_INVALID")
 if record.get("status") not in ("GOOD","REVOKED","SUSPENDED","UNKNOWN"):e.append("REVOCATION_STATUS_INVALID")
 if record.get("status")!="GOOD":e.append("IDENTITY_REVOKED_OR_NOT_GOOD:"+str(record.get("status")))
 if not is_int(record.get("this_update")) or not is_int(record.get("next_update")) or record.get("next_update",0)<=record.get("this_update",0):e.append("REVOCATION_INTERVAL_INVALID")
 else:
  if now<record["this_update"]:e.append("REVOCATION_FROM_FUTURE")
  if now>record["next_update"] or now-record["this_update"]>max_age:e.append("REVOCATION_EVIDENCE_STALE")
 if record.get("signature_valid") is not True:e.append("REVOCATION_SIGNATURE_NOT_VERIFIED")
 return {"valid":not e,"errors":e,"synthetic_only":True,"production_status_verified":False}
def assurance_check(actual:str,required:str,step_up:dict)->dict:
 levels={"AAL1":1,"AAL2":2,"AAL3":3}
 errors=[]
 if actual not in levels or required not in levels:errors.append("ASSURANCE_LEVEL_INVALID")
 elif levels[actual]<levels[required]:errors.append("ASSURANCE_LEVEL_TOO_LOW")
 if required in ("AAL2","AAL3") and step_up.get("user_verified") is not True:errors.append("STEP_UP_USER_VERIFICATION_REQUIRED")
 if required=="AAL3" and step_up.get("hardware_bound") is not True:errors.append("AAL3_HARDWARE_BOUND_REQUIRED")
 return {"valid":not errors,"actual":actual,"required":required,"errors":errors}
def repo27_policy_check(base:Path=ROOT)->dict:
 p=base/"DeploymentAuthorityProof/authorityproof/core.py"
 r=base/"DeploymentAuthorityProof/examples/live-authority-decision.json"
 a=readj(r)
 return {"repo27_present":p.is_file(),"repo27_live_decision":a.get("decision","NOT_VERIFIED"),
 "roles":list(ROLES),"quorum_required":4,"distinct_principals_required":True,
 "live_approval_count":a.get("approval_set",{}).get("valid_approvals",0),
 "execution_enabled":False}
def evaluate_live(base:Path=ROOT,now:int=1800000000)->dict:
 ta=readj(base/"TrustAnchorProof/examples/live-trust-anchor-decision.json")
 auth=readj(base/"AuthorityProof/examples/live-authority-decision.json")
 ready=readj(base/"ReadinessProof/examples/live-readiness-report.json")
 # ReadinessProof schema stores level under readiness.level.
 level=ready.get("readiness",{}).get("level","NOT_VERIFIED")
 # TrustAnchorProof live file may use a different name; absence is not success.
 ta_decision=ta.get("decision","NOT_VERIFIED")
 return {"schema":"ProductionIdentityTrustLiveDecision/1","decision":"BLOCK","readiness_level":"L0_BLOCKED",
 "production_identity":{"status":"NOT_VERIFIED","reason":"No production OIDC/WebAuthn/passkey verifier or authenticated principal registry is provisioned."},
 "trust_anchors":{"status":"NOT_VERIFIED","reason":"No independently provisioned and pinned production root/intermediate chain is evidenced.","trustanchorproof_live_decision":ta_decision},
 "authenticated_time":{"status":"NOT_VERIFIED","reason":"No production TSA token verifier and authenticated clock source is provisioned."},
 "revocation":{"status":"NOT_VERIFIED","reason":"No authenticated fresh production CRL/OCSP status evidence is present."},
 "asymmetric_signatures":{"status":"NOT_VERIFIED","reason":"No production signature verifier or trusted signing keys are provisioned."},
 "assurance":{"status":"NOT_VERIFIED","required_for_step_up":"AAL2 minimum; AAL3 for high-risk owner/security authority"},
 "upstream":{"repo27":repo27_policy_check(base),"authorityproof_decision":auth.get("decision","NOT_VERIFIED"),
  "trustanchorproof_decision":ta_decision,"readinessproof_level":level,
  "readinessproof_live_verdict":ready.get("readiness_verdict","NOT_VERIFIED")},
 "blockers":["PRODUCTION_IDENTITY_NOT_VERIFIED","TRUST_ANCHORS_NOT_VERIFIED","AUTHENTICATED_TIME_NOT_VERIFIED",
 "PRODUCTION_ASYMMETRIC_SIGNATURES_NOT_VERIFIED","LIVE_REVOCATION_STATUS_NOT_VERIFIED",
 "IDENTITY_ASSURANCE_NOT_VERIFIED","READINESS_L1_FOUNDATION_GAPS_OPEN"],
 "readiness":{"current":"L0_BLOCKED","L1_requires":["production identity authenticated","production trust anchors verified","authenticated time verified"],
 "upstream_reported_level":level,"upstream_gap_count":ready.get("gap_count")},
 "execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
