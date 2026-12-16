import hashlib,json
from pathlib import Path
from .core import canon
class Audit:
 def __init__(self,path):self.path=Path(path)
 def append(self,event):
  rows=self.path.read_text().splitlines() if self.path.exists() else []
  prev=json.loads(rows[-1])["hash"] if rows else "0"*64
  allowed={k:event[k] for k in ("event","decision","subject_fingerprint","issuer_fingerprint","assurance_level","status","reason","evidence_digest") if k in event}
  body={"seq":len(rows)+1,"previous_hash":prev,"event":allowed,"secrets_included":False}
  body["hash"]=hashlib.sha256(canon(body)).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canon(body).decode()+"\n")
  return body
 def verify(self):
  prev="0"*64;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   x=json.loads(line);h=x.pop("hash")
   if x.get("seq")!=n+1 or x.get("previous_hash")!=prev or hashlib.sha256(canon(x)).hexdigest()!=h:raise ValueError("identity trust audit chain invalid")
   prev=h;n+=1
  return {"valid":True,"entries":n,"head":prev}
