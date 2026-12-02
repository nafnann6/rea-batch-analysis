"""Authenticated encrypted bundles; AES-256-CBC/PBKDF2 plus encrypt-then-HMAC."""
import os,sys,pathlib,subprocess,hashlib,hmac,tempfile
mode,source,dest=sys.argv[1:];key=os.environ['REA_ARCHIVE_KEY'];mac_key=hashlib.sha256(b'rea-artifact-mac-v1\0'+key.encode()).digest();magic=b'REAENC1\0'
with tempfile.TemporaryDirectory() as tmp:
 cipher=pathlib.Path(tmp)/'cipher'
 if mode=='encrypt':
  subprocess.run(['openssl','enc','-aes-256-cbc','-pbkdf2','-iter','200000','-salt','-pass','env:REA_ARCHIVE_KEY','-in',source,'-out',str(cipher)],check=True)
  mac=hmac.new(mac_key,magic,hashlib.sha256)
  with cipher.open('rb') as f:
   while b:=f.read(1024*1024):mac.update(b)
  with open(dest,'wb') as out,cipher.open('rb') as f:
   out.write(magic+mac.digest())
   while b:=f.read(1024*1024):out.write(b)
 elif mode=='decrypt':
  mac=hmac.new(mac_key,magic,hashlib.sha256)
  with open(source,'rb') as f,cipher.open('wb') as out:
   if f.read(8)!=magic:raise ValueError('Invalid encrypted bundle')
   expected=f.read(32)
   while b:=f.read(1024*1024):mac.update(b);out.write(b)
  if not hmac.compare_digest(expected,mac.digest()):raise ValueError('Bundle authentication failed')
  subprocess.run(['openssl','enc','-d','-aes-256-cbc','-pbkdf2','-iter','200000','-pass','env:REA_ARCHIVE_KEY','-in',str(cipher),'-out',dest],check=True)
 else:raise ValueError('Use encrypt or decrypt')
