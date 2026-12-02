"""Index simple string resources from a validated Android resource table."""
import zipfile,json,struct,pathlib,sys
pools=json.load(open(sys.argv[2]));pools={p['pool_offset']:p['strings'] for p in pools if p['member']=='resources.arsc'}
strings=pools[12];out=[]
with zipfile.ZipFile(sys.argv[1]) as z:b=z.read('resources.arsc')
def u32(p):return struct.unpack_from('<I',b,p)[0]
def u16(p):return struct.unpack_from('<H',b,p)[0]
p=12
while p<len(b):
 typ,header,size=struct.unpack_from('<HHI',b,p)
 if not size:break
 if typ==0x200:
  package=u32(p+8);keys=pools[p+u32(p+276)];types=pools[p+u32(p+268)];q=p+header
  while q<p+size:
   t,h,n=struct.unpack_from('<HHI',b,q)
   if not n:break
   if t==0x201:
    tid,flags=b[q+8],b[q+9];count,start=u32(q+12),u32(q+16)
    for i in range(count):
     if flags&1:entry=u16(q+h+4*i);offset=4*u16(q+h+4*i+2)
     elif flags&2:entry=i;v=u16(q+h+2*i);offset=0xffffffff if v==65535 else v*4
     else:entry=i;offset=u32(q+h+4*i)
     if offset==0xffffffff:continue
     e=q+start+offset;sz,ef=u16(e),u16(e+2)
     if ef&1:continue
     if ef&8:key=sz;kind=ef>>8;value=u32(e+4)
     else:key=u32(e+4);kind=b[e+sz+3];value=u32(e+sz+4)
     if kind==3 and key<len(keys) and value<len(strings):out.append({'resource_id':hex(package<<24|tid<<16|entry),'type':types[tid-1]['text'],'name':keys[key]['text'],'value':strings[value]['text'],'entry_offset':e,'string_offset':strings[value]['offset']})
   q+=n
 p+=size
pathlib.Path(sys.argv[3]).write_text(json.dumps(out,indent=2))
