"""Decode DEX method annotations to retain network declarations without running APKs."""
import json,struct,zipfile,pathlib,sys,re
out=[]
with zipfile.ZipFile(sys.argv[1]) as z:
 for member in z.namelist():
  if not member.endswith('.dex'):continue
  b=z.read(member)
  def u32(p):return struct.unpack_from('<I',b,p)[0]
  def u16(p):return struct.unpack_from('<H',b,p)[0]
  def leb(p):
   v=s=0
   while True:
    n=b[p];p+=1;v|=(n&127)<<s;s+=7
    if not n&128:return v,p
  strings=[]
  for i in range(u32(56)):
   p=u32(u32(60)+4*i);_,p=leb(p);strings.append(b[p:b.index(b'\0',p)].decode('utf8','replace'))
  types=[strings[u32(u32(68)+4*i)] for i in range(u32(64))]
  def annotation(p):
   typ,p=leb(p);size,p=leb(p);a={'type':types[typ],'elements':{}}
   for _ in range(size):
    key,p=leb(p);v,p=value(p);a['elements'][strings[key]]=v
   return a,p
  def value(p):
   header=b[p];p+=1;typ=header&31;n=(header>>5)+1
   if typ==0x1c:
    count,p=leb(p);a=[]
    for _ in range(count):v,p=value(p);a.append(v)
    return a,p
   if typ==0x1d:return annotation(p)
   if typ==0x1e:return None,p
   if typ==0x1f:return bool(header>>5),p
   v=int.from_bytes(b[p:p+n],'little');p+=n
   return (strings[v] if typ==0x17 else types[v] if typ==0x18 else {'type':typ,'value':v}),p
  for i in range(u32(96)):
   c=u32(100)+32*i;p=u32(c+20)
   if not p:continue
   fields,methods,params=u32(p+4),u32(p+8),u32(p+12)
   for j in range(methods):
    mi=u32(p+16+fields*8+j*8);aoff=u32(p+20+fields*8+j*8)
    annotations=[]
    for k in range(u32(aoff)):
     ap=u32(aoff+4+k*4);a,_=annotation(ap+1);annotations.append(a)
    if re.search(r'v2/|access.token|login|register|attestation|device.token',json.dumps(annotations),re.I):
     m=u32(92)+mi*8
     out.append({'member':member,'class':types[u16(m)],'method':strings[u32(m+4)],'method_index':mi,'annotations_offset':aoff,'annotations':annotations})
pathlib.Path(sys.argv[2]).write_text(json.dumps(out,indent=2))
