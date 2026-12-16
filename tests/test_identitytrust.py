import copy,json,tempfile,unittest
from pathlib import Path
from identitytrust.core import *
from identitytrust.audit import Audit
HERE=Path(__file__).resolve().parents[1];FIX=HERE/"fixtures/synthetic";NOW=1800000000
def fixture(n):return readj(FIX/n)
class IdentityTrustTests(unittest.TestCase):
 def test_exact_28_upstream_manifests_pass(self):
  x=upstream_preflight();self.assertEqual(x["count"],28);self.assertTrue(x["valid"])
 def test_synthetic_webauthn_assertion_shape_passes(self):
  self.assertEqual(identity_shape(fixture("webauthn-assertion.json"),NOW),[])
 def test_oidc_assertion_shape_passes(self):
  x=fixture("webauthn-assertion.json");x.update({"provider":"oidc","subject":"synthetic-subject","nonce":"nonce","jwks_fingerprint":"a"*64,"alg":"ES256","kid":"synthetic-kid"})
  self.assertEqual(identity_shape(x,NOW),[])
 def test_forged_assertion_shape_rejected(self):
  x=fixture("webauthn-assertion.json");x["signature"]="forged"
  self.assertIn("ASSERTION_SIGNATURE_SHAPE_INVALID",identity_shape(x,NOW))
 def test_expired_assertion_rejected(self):
  x=fixture("webauthn-assertion.json");x["expires_at"]=NOW-1
  self.assertIn("ASSERTION_EXPIRED",identity_shape(x,NOW))
 def test_future_assertion_rejected(self):
  x=fixture("webauthn-assertion.json");x["issued_at"]=NOW+1
  self.assertIn("ASSERTION_FROM_FUTURE",identity_shape(x,NOW))
 def test_oidc_disallowed_algorithm_rejected(self):
  x=fixture("webauthn-assertion.json");x.update({"provider":"oidc","alg":"none","subject":"s","nonce":"n","jwks_fingerprint":"a"*64,"kid":"k"})
  self.assertIn("OIDC_ALGORITHM_NOT_ALLOWED",identity_shape(x,NOW))
 def test_webauthn_user_verification_required(self):
  x=fixture("webauthn-assertion.json");x["user_verified"]=False
  self.assertIn("WEBAUTHN_USER_VERIFICATION_REQUIRED",identity_shape(x,NOW))
 def test_identity_signature_production_not_verified(self):
  self.assertEqual(verify_identity_signature({}, {})["status"],"NOT_VERIFIED")
 def test_principal_registry_fingerprint_only_passes(self):
  self.assertTrue(principal_registry_check(fixture("principal-registry.json"))["valid"])
 def test_registry_pii_rejected(self):
  x=fixture("principal-registry.json");x["principals"][0]["email"]="fixture@example.invalid"
  self.assertIn("PII_OR_SECRET_FIELD_PRESENT",principal_registry_check(x)["errors"])
 def test_duplicate_principal_fingerprint_rejected(self):
  x=fixture("principal-registry.json");x["principals"].append(copy.deepcopy(x["principals"][0]))
  self.assertIn("DUPLICATE_PRINCIPAL_FINGERPRINT",principal_registry_check(x)["errors"])
 def test_synthetic_certificate_chain_passes(self):
  self.assertTrue(verify_cert_chain(fixture("certificate-chain.json"),NOW,"deployment-approval")["valid"])
 def test_expired_certificate_rejected(self):
  x=fixture("certificate-chain.json");x["certificates"][2]["not_after"]=NOW-1
  self.assertIn("CERT_EXPIRED:leaf",verify_cert_chain(x,NOW,"deployment-approval")["errors"])
 def test_broken_certificate_chain_rejected(self):
  x=fixture("certificate-chain.json");x["certificates"][2]["issuer_fingerprint"]="f"*64
  self.assertIn("CERT_CHAIN_BROKEN:leaf",verify_cert_chain(x,NOW,"deployment-approval")["errors"])
 def test_unpinned_root_rejected(self):
  x=fixture("certificate-chain.json");x["certificates"][0]["pinned_root"]=False
  self.assertIn("ROOT_NOT_PINNED",verify_cert_chain(x,NOW,"deployment-approval")["errors"])
 def test_certificate_purpose_mismatch_rejected(self):
  self.assertIn("CERT_PURPOSE_MISMATCH",verify_cert_chain(fixture("certificate-chain.json"),NOW,"code-signing")["errors"])
 def test_certificate_signature_unverified_rejected(self):
  x=fixture("certificate-chain.json");x["certificates"][1]["signature_valid"]=False
  self.assertIn("CERT_SIGNATURE_NOT_VERIFIED:intermediate",verify_cert_chain(x,NOW,"deployment-approval")["errors"])
 def test_tsa_fixture_shape_and_freshness_pass(self):
  self.assertTrue(verify_tsa(fixture("tsa-token.json"),NOW)["valid"])
 def test_stale_timestamp_rejected(self):
  x=fixture("tsa-token.json");x["gen_time"]=NOW-1000
  self.assertIn("TSA_TOKEN_STALE",verify_tsa(x,NOW)["errors"])
 def test_timestamp_clock_skew_rejected(self):
  x=fixture("tsa-token.json");x["gen_time"]=NOW+500
  self.assertIn("TSA_CLOCK_SKEW_EXCEEDED",verify_tsa(x,NOW)["errors"])
 def test_timestamp_replay_rejected(self):
  x=fixture("tsa-token.json");x["nonce_replayed"]=True
  self.assertIn("TSA_NONCE_REPLAYED",verify_tsa(x,NOW)["errors"])
 def test_tsa_signature_invalid_rejected(self):
  x=fixture("tsa-token.json");x["signature_valid"]=False
  self.assertIn("TSA_SIGNATURE_NOT_VERIFIED",verify_tsa(x,NOW)["errors"])
 def test_asymmetric_signature_interface_not_verified(self):
  self.assertEqual(verify_asymmetric_signature({})["status"],"NOT_VERIFIED")
 def test_good_revocation_status_passes_synthetic(self):
  self.assertTrue(verify_revocation(fixture("revocation.json"),NOW)["valid"])
 def test_revoked_identity_rejected(self):
  x=fixture("revocation.json");x["status"]="REVOKED"
  self.assertIn("IDENTITY_REVOKED_OR_NOT_GOOD:REVOKED",verify_revocation(x,NOW)["errors"])
 def test_suspended_identity_rejected(self):
  x=fixture("revocation.json");x["status"]="SUSPENDED"
  self.assertIn("IDENTITY_REVOKED_OR_NOT_GOOD:SUSPENDED",verify_revocation(x,NOW)["errors"])
 def test_stale_revocation_evidence_rejected(self):
  x=fixture("revocation.json");x["next_update"]=NOW-1
  self.assertIn("REVOCATION_EVIDENCE_STALE",verify_revocation(x,NOW)["errors"])
 def test_revocation_subject_fingerprint_required(self):
  x=fixture("revocation.json");x["subject_fingerprint"]="bad"
  self.assertIn("REVOCATION_SUBJECT_FINGERPRINT_INVALID",verify_revocation(x,NOW)["errors"])
 def test_assurance_aal2_satisfied(self):
  self.assertTrue(assurance_check("AAL2","AAL2",{"user_verified":True})["valid"])
 def test_wrong_assurance_level_rejected(self):
  self.assertIn("ASSURANCE_LEVEL_TOO_LOW",assurance_check("AAL1","AAL2",{})["errors"])
 def test_aal3_requires_hardware_binding(self):
  self.assertIn("AAL3_HARDWARE_BOUND_REQUIRED",assurance_check("AAL3","AAL3",{"user_verified":True})["errors"])
 def test_step_up_requires_user_verification(self):
  self.assertIn("STEP_UP_USER_VERIFICATION_REQUIRED",assurance_check("AAL2","AAL2",{})["errors"])
 def test_repo27_four_role_policy_integration(self):
  x=repo27_policy_check();self.assertTrue(x["repo27_present"]);self.assertEqual(x["quorum_required"],4)
  self.assertEqual(x["roles"],list(ROLES));self.assertFalse(x["execution_enabled"])
 def test_live_evaluation_blocked_l0(self):
  x=evaluate_live();self.assertEqual(x["decision"],"BLOCK");self.assertEqual(x["readiness_level"],"L0_BLOCKED")
 def test_live_identity_trust_and_time_not_verified(self):
  x=evaluate_live();self.assertEqual(x["production_identity"]["status"],"NOT_VERIFIED")
  self.assertEqual(x["trust_anchors"]["status"],"NOT_VERIFIED");self.assertEqual(x["authenticated_time"]["status"],"NOT_VERIFIED")
 def test_readiness_remains_l0_and_authority_not_live(self):
  x=evaluate_live();self.assertEqual(x["upstream"]["readinessproof_level"],"L0_BLOCKED")
  self.assertEqual(x["upstream"]["authorityproof_decision"],"BLOCK")
 def test_no_execution_flags_enabled(self):
  self.assertFalse(any(evaluate_live()["execution"].values()))
 def test_audit_chain_valid_and_redacted(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl");a.append({"event":"IDENTITY_BLOCK","decision":"BLOCK","password":"never-store"})
   self.assertTrue(a.verify()["valid"]);self.assertNotIn("never-store",a.path.read_text())
 def test_audit_tamper_detected(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl");a.append({"event":"BLOCK"});a.path.write_text(a.path.read_text().replace("BLOCK","ALLOW"))
   with self.assertRaises(ValueError):a.verify()
 def test_fuzz_assertion_wrong_types_fail_closed(self):
  x=fixture("webauthn-assertion.json")
  for v in (None,[],{},0,True):
   y=copy.deepcopy(x);y["signature"]=v
   self.assertTrue(identity_shape(y,NOW))
 def test_fuzz_certificate_expiry_types_fail_closed(self):
  x=fixture("certificate-chain.json")
  for v in ("later",None,[],True):
   y=copy.deepcopy(x);y["certificates"][0]["not_after"]=v
   self.assertTrue(verify_cert_chain(y,NOW,"deployment-approval")["errors"])
 def test_fuzz_timestamp_time_types_fail_closed(self):
  x=fixture("tsa-token.json")
  for v in ("now",None,[],True):
   y=copy.deepcopy(x);y["gen_time"]=v
   self.assertIn("TSA_TIME_INVALID",verify_tsa(y,NOW)["errors"])
 def test_fuzz_revocation_status_fail_closed(self):
  x=fixture("revocation.json")
  for v in ("GOOD ",None,{},True):
   y=copy.deepcopy(x);y["status"]=v
   self.assertFalse(verify_revocation(y,NOW)["valid"])
if __name__=="__main__":unittest.main(verbosity=2)
