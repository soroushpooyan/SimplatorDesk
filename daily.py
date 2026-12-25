"""Public runner. Decrypt the owner's engine in disposable runner storage.
Only site/ is published. No credential persistence, pull requests or cache."""
from pathlib import Path
import os,sys,io,zipfile,hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def key(pw,salt):
 return hashlib.pbkdf2_hmac('sha256',pw,salt,600000,32)
def extract(pw):
 data=Path('engine.bin').read_bytes()
 buf=AESGCM(key(pw,data[:16])).decrypt(data[16:28],data[28:],b'GKDS engine')
 target=Path('private-build').resolve();target.mkdir()
 with zipfile.ZipFile(io.BytesIO(buf)) as z:
  for name in z.namelist():
   dst=(target/name).resolve()
   if not dst.is_relative_to(target):raise ValueError('Unsafe archive')
   dst.parent.mkdir(exist_ok=True,parents=True);dst.write_bytes(z.read(name))
 return target
if __name__=='__main__':
 pw=os.environ.pop('DESK_PASSWORD','').encode()
 if not pw:raise RuntimeError('Set DESK_PASSWORD in Actions secrets')
 target=extract(pw)
 os.chdir(target);sys.path.insert(0,str(target))
 import refresh
 refresh.build(pw)
 assert set(p.name for p in Path('site').iterdir())==set('desk.js index.html style.css replay.js pine.js data.json snapshot.json'.split())

