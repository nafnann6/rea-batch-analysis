"""Lightweight DEX candidate index; instruction-window hits require REA confirmation."""
import struct,zipfile,json,re,pathlib,sys
PAT=re.compile(r'client.?id|client.?secret|redirect.?uri|code.?challenge|code.?verifier|/api/v1/authorize|/api/v1/access_token|oauth2|oauth\.reddit|scope[s]?$|S256$|installed_client|android_auth|oauth/access-token|sessionCookie|Authorization|auth/v[12]|authToken|recaptcha',re.I)
def index(data):
 def u32(p):return struct.unpack_from('<I',data,p)[0]
 def u16(p):return struct.unpack_from('<H',data,p)[0]
 def leb(p):
  n=shift=0
  while True:
   b=data[p];p+=1;n|=(b&127)<<shift;shift+=7
   if not b&128:return n,p
 strings=[]
 for i in range(u32(56)):
  p=u32(u32(60)+4*i);_,p=leb(p);strings.append(data[p:data.index(b'\0',p)].decode('utf8','replace'))
 types=[strings[u32(u32(68)+4*i)] for i in range(u32(64))]
 methods=[]
 for i in range(u32(88)):
  p=u32(92)+8*i;methods.append((types[u16(p)],strings[u32(p+4)]))
 candidates=[]
 for i in range(u32(96)):
  p=u32(100)+32*i;class_name=types[u32(p)];off=u32(p+24)
  if not off:continue
  counts=[]
  for _ in range(4):n,off=leb(off);counts.append(n)
  for _ in range(counts[0]+counts[1]):_,off=leb(off);_,off=leb(off)
  for count in counts[2:]:
   mi=0
   for _ in range(count):
    delta,off=leb(off);mi+=delta;_,off=leb(off);code,off=leb(off)
    if not code:continue
    end=code+16+u32(code+12)*2;refs=[]
    for q in range(code+16,end,2):
     op=data[q]
     if op==0x1a and q+4<=end:si=u16(q+2)
     elif op==0x1b and q+6<=end:si=u32(q+2)
     else:continue
     if si<len(strings):refs.append({'offset':q,'string_index':si,'text':strings[si]})
    resource_hits=[name for name,raw in RESOURCE_IDS.items() if raw in data[code+16:end]]
    if resource_hits or any(PAT.search(r['text']) for r in refs):
     candidates.append({'class':class_name,'method':methods[mi][1],'method_index':mi,'code_offset':code,'resource_candidates':resource_hits,'candidate_string_references':refs})
 return candidates
RESOURCE_IDS={}
if len(sys.argv)>3:
 for v in json.load(open(sys.argv[3])):
  if v['name'] in ['oauth_client_id','google_sso_client_id','auth_uri_default','base_uri_default','reddit_uri_default']:
   RESOURCE_IDS[v['name']]=bytes.fromhex(v['resource_id'][2:])[::-1]
out=[]
with zipfile.ZipFile(sys.argv[1]) as z:
 for n in z.namelist():
  if n.endswith('.dex'):
   out.append({'member':n,'candidates':index(z.read(n))})
pathlib.Path(sys.argv[2]).write_text(json.dumps({'method':'heuristic const-string instruction windows; validate with REA method decompilation','members':out},indent=2))
