"""Extract validated Android binary string pools with byte offsets."""
import struct,zipfile,re,json,sys,pathlib
out=[]
with zipfile.ZipFile(sys.argv[1]) as z:
 for member in ['resources.arsc','AndroidManifest.xml']:
  b=z.read(member)
  for m in re.finditer(b'\x01\x00\x1c\x00',b):
   p=m.start()
   try:
    size,count,styles,flags,start,style=struct.unpack_from('<6I',b,p+4)
    if size<28 or p+size>len(b) or count>1000000 or start>=size:continue
    def length(q,wide):
     if wide:
      v=struct.unpack_from('<H',b,q)[0];q+=2
      if v&32768:v=((v&32767)<<16)|struct.unpack_from('<H',b,q)[0];q+=2
     else:
      v=b[q];q+=1
      if v&128:v=((v&127)<<8)|b[q];q+=1
     return v,q
    strings=[]
    for i in range(count):
     q=p+start+struct.unpack_from('<I',b,p+28+4*i)[0];offset=q
     if flags&256:
      _,q=length(q,False);n,q=length(q,False);s=b[q:q+n].decode('utf8','replace')
     else:
      n,q=length(q,True);s=b[q:q+2*n].decode('utf-16le','replace')
     strings.append({'index':i,'offset':offset,'text':s})
    out.append({'member':member,'pool_offset':p,'strings':strings})
   except (ValueError,IndexError,struct.error,UnicodeError):continue
pathlib.Path(sys.argv[2]).write_text(json.dumps(out,indent=2))
