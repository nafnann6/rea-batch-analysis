import json,struct,pathlib,sys
p=pathlib.Path(sys.argv[1]); out=pathlib.Path(sys.argv[2]); data=p.read_bytes(); header_size=struct.unpack_from('<I',data,4)[0]; json_size=struct.unpack_from('<I',data,12)[0]; header=json.loads(data[16:16+json_size]); base=8+header_size
manifest=[]
def walk(tree,rel=pathlib.Path()):
 for name,v in tree.items():
  r=rel/name
  if 'files' in v:walk(v['files'],r)
  elif 'offset' in v and not v.get('unpacked'):
   dst=out/r;dst.parent.mkdir(parents=True,exist_ok=True);start=base+int(v['offset']);dst.write_bytes(data[start:start+v['size']]);manifest.append(str(r))
walk(header['files']); print(len(manifest),'files extracted')
