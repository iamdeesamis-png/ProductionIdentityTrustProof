import argparse,json,hashlib
from pathlib import Path
from .core import *
from .audit import Audit
OUT=Path(__file__).resolve().parent.parent/"examples"
def write(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
def synthetic(base):
 f=base/"fixtures/synthetic";now=1800000000
 chain=readj(f/"certificate-chain.json");tsa=readj(f/"tsa-token.json");rev=readj(f/"revocation.json")
 reg=readj(f/"principal-registry.json");assertion=readj(f/"webauthn-assertion.json")
 return {"schema":"IdentityTrustSyntheticSimulation/1","synthetic_only":True,
 "identity_shape":{"errors":identity_shape(assertion,now),"signature":verify_identity_signature(assertion,{})},
 "principal_registry":principal_registry_check(reg),
 "certificate_chain":verify_cert_chain(chain,now,"deployment-approval"),
 "timestamp":verify_tsa(tsa,now),
 "revocation":verify_revocation(rev,now),
 "asymmetric_signature":verify_asymmetric_signature({"synthetic_vector":True}),
 "assurance":assurance_check("AAL2","AAL2",{"user_verified":True}),
 "production_identity_established":False,"production_trust_established":False,
 "authenticated_time_established":False,"execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
def main():
 ap=argparse.ArgumentParser(prog="identitytrust");sp=ap.add_subparsers(dest="cmd",required=True)
 for x in ("preflight","evaluate-live","simulate-synthetic","verify-audit","verify-bundle"):sp.add_parser(x)
 a=ap.parse_args();base=Path(__file__).resolve().parent.parent
 if a.cmd=="preflight":print(json.dumps(upstream_preflight(),indent=2));return
 if a.cmd=="verify-audit":print(json.dumps(Audit(OUT/"identity-trust-audit.jsonl").verify(),indent=2));return
 if a.cmd=="simulate-synthetic":
  x=synthetic(base);write(OUT/"synthetic-identity-trust-simulation.json",x);print(json.dumps(x,indent=2));return
 if a.cmd=="verify-bundle":
  b=json.loads((OUT/"identity-trust-bundle.json").read_text());h=b.pop("bundle_sha256")
  ok=hashlib.sha256(json.dumps(b,sort_keys=True,separators=(",",":")).encode()).hexdigest()==h
  print(json.dumps({"valid":ok,"bundle_sha256":h},indent=2));return
 live=evaluate_live();write(OUT/"live-identity-trust-decision.json",live)
 audit=Audit(OUT/"identity-trust-audit.jsonl");audit.append({"event":"LIVE_IDENTITY_TRUST_EVALUATED","decision":"BLOCK","status":"NOT_VERIFIED","reason":"production identity, trust anchors and authenticated time unavailable"})
 bundle={"schema":"IdentityTrustOfflineBundle/1","live":live,"audit":audit.verify(),"upstream":upstream_preflight(),
 "synthetic_fixture_separate":True,"execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
 bundle["bundle_sha256"]=hashlib.sha256(json.dumps(bundle,sort_keys=True,separators=(",",":")).encode()).hexdigest()
 write(OUT/"identity-trust-bundle.json",bundle);print(json.dumps(live,indent=2))
if __name__=="__main__":main()
