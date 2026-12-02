"""Decode package configuration from supplied APK and REA startup Evidence."""
import pathlib,zipfile,subprocess,tempfile,hashlib,json,base64,re,struct,sys
apk=pathlib.Path(sys.argv[1]);evidence=json.load(open(sys.argv[2]))
source=evidence['normalized_result']['source']['text'];encoded=re.search(r'Base64.decode\("([A-Za-z0-9+/=]+)"',source)[1];config=base64.b64decode(encoded)
with tempfile.TemporaryDirectory() as d:
 d=pathlib.Path(d)
 with zipfile.ZipFile(apk) as z:(d/'cert.p7').write_bytes(z.read('META-INF/REDREADE.RSA'))
 subprocess.run(['openssl','pkcs7','-inform','DER','-in',str(d/'cert.p7'),'-print_certs','-out',str(d/'cert.pem')],check=True)
 cert=subprocess.check_output(['openssl','x509','-in',str(d/'cert.pem'),'-outform','DER'])
 key=hashlib.sha256(cert+b'org.quantumbadger.redreader').digest();offset=0;records=[]
 while offset<len(config):
  size=config[offset];offset+=1
  if not size:break
  cipher=config[offset:offset+size];offset+=size;(d/'block').write_bytes(cipher)
  # Key derives solely from public package certificate and package name.
  res=subprocess.run(['openssl','enc','-d','-aes-256-cbc','-K',key.hex(),'-iv','0'*32,'-in',str(d/'block')],capture_output=True)
  if res.returncode:records.append({'offset':offset-size,'size':size,'decoded':False});continue
  data=res.stdout;n=struct.unpack_from('>H',data,0)[0];name=data[2:2+n].decode();pos=2+n;n=struct.unpack_from('>H',data,pos)[0];value=data[pos+2:pos+2+n].decode()
  records.append({'offset':offset-size,'size':size,'decoded':True,'name':name,'value':value})
out={'source_evidence_id':evidence['evidence_id'],'apk_sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'certificate_sha256':hashlib.sha256(cert).hexdigest(),'algorithm':'AES-256-CBC PKCS padding, key=SHA256(certificate DER || UTF8(package name)), IV=16 zero bytes','records':records}
pathlib.Path(sys.argv[3]).write_text(json.dumps(out,indent=2));print('Package configuration decoded into encrypted-report staging')
