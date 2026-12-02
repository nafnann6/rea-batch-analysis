import pathlib,subprocess,json,hashlib,zipfile,tarfile,sys,os,re,struct,time
ROOT=pathlib.Path.cwd(); PACK=ROOT/'packages'; OUT=ROOT/'results'; EXT=ROOT/'extracted'
OUT.mkdir(exist_ok=True);EXT.mkdir(exist_ok=True)
results=[]
def run(label,args,timeout=360):
 start=time.time(); target=OUT/(label+'.json')
 with target.open('w') as f, (OUT/(label+'.stderr')).open('w') as e:
  try:r=subprocess.run(['rea',*map(str,args),'--json'],stdout=f,stderr=e,timeout=timeout);code=r.returncode
  except subprocess.TimeoutExpired:code=124
 results.append({'label':label,'exit_code':code,'seconds':round(time.time()-start,1),'file':target.name})
 print(label,code,flush=True);(OUT/'job-index.json').write_text(json.dumps(results,indent=2))
 return code
manifest=json.loads((PACK/'SHA256.json').read_text())
for name,digest in manifest.items():
 p=PACK/name
 if p.exists():assert hashlib.sha256(p.read_bytes()).hexdigest()==digest,name
(OUT/'package-hashes.json').write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in PACK.iterdir() if p.is_file()},indent=2))
mode=sys.argv[1]
if mode=='reddit-official':
 from reddit_analysis import analyze
 analyze(PACK,OUT,EXT,run)
elif mode=='redreader':
 apk=PACK/'redreader-1-27.apk'; cls='org.quantumbadger.redreader.reddit.api.RedditOAuth'
 run('redreader-package',['inspect-android-package',apk,'--detail','complete'])
 run('redreader-globalconfig',['inspect-android-class',apk,'org.quantumbadger.redreader.common.GlobalConfig','--detail','complete'])
 for method in ['getAppId','getPromptUri','fetchRefreshTokenSynchronous','fetchAccessTokenSynchronous','fetchAnonymousAccessTokenSynchronous','fetchUserInfoSynchronous','<clinit>']:
  run('redreader-'+method.strip('<>'),['inspect-android-method',apk,cls,method,'--detail','complete'])
 run('redreader-application-classes',['search-android-classes',apk,'RedReader'])
 run('redreader-application',['inspect-android-class',apk,'org.quantumbadger.redreader.RedReader','--detail','complete'])
 run('redreader-onCreate',['inspect-android-method',apk,'org.quantumbadger.redreader.RedReader','onCreate','--detail','complete'])
 run('redreader-signature',['inspect-apk-signature',apk,'--detail','complete'])
 run('redreader-config-lambda',['inspect-android-method',apk,'kotlin.collections.AbstractMap$$ExternalSyntheticLambda0','invoke','--overload-index','0','--detail','complete'])
 subprocess.run([sys.executable,'scripts/decode-config.py',str(apk),str(OUT/'redreader-onCreate.json'),str(OUT/'redreader-decoded-config.json')],check=True)
 # Same entries, different APK envelope: preserve exact input distinction.
 with zipfile.ZipFile(apk) as a,zipfile.ZipFile(PACK/'RedReader-v1.27.apk') as b:
  (OUT/'redreader-member-comparison.json').write_text(json.dumps({'same_names':a.namelist()==b.namelist(),'changed_members':[n for n in a.namelist() if a.read(n)!=b.read(n)]},indent=2))
elif mode=='beeper-android':
 apkm=next(PACK.glob('*.apkm'));dest=EXT/'beeper-android'
 with zipfile.ZipFile(apkm) as z:z.extractall(dest)
 run('beeper-android-package',['inspect-android-package',dest/'base.apk','--detail','complete'])
 with zipfile.ZipFile(dest/'split_config.arm64_v8a.apk') as z:z.extract('lib/arm64-v8a/libgojni.so',dest)
 run('beeper-android-go',['inspect-go-binary',dest/'lib/arm64-v8a/libgojni.so','--max-input-bytes','268435456','--detail','complete'],600)
 run('beeper-android-reddit-classes',['search-android-classes',dest/'base.apk','reddit'])
 run('beeper-android-Reddit-classes',['search-android-classes',dest/'base.apk','Reddit'])
 # Record selected strings in APK members, bounded excerpts retain exact offsets.
 scans=[]
 for apk in dest.glob('*.apk'):
  with zipfile.ZipFile(apk) as z:
   for n in z.namelist():
    if n.endswith(('.dex','.so','.json','.xml')):
     data=z.read(n);hits=list(re.finditer(b'reddit',data,re.I))
     if hits:scans.append({'apk':apk.name,'member':n,'sha256':hashlib.sha256(data).hexdigest(),'count':len(hits),'hits':[{'offset':m.start(),'text':data[max(0,m.start()-120):m.end()+240].decode('utf8','replace')} for m in hits[:100]]})
 (OUT/'beeper-android-reddit-strings.json').write_text(json.dumps(scans,indent=2))
elif mode=='beeper-desktop':
 archive=PACK/'rea-beeper-4.3.366-resources.tar.gz';dest=EXT/'beeper-4.3.366';dest.mkdir(exist_ok=True)
 with tarfile.open(archive) as t:t.extractall(dest,filter='data')
 subprocess.run([sys.executable,'scripts/asar-extract.py',str(dest/'Resources/app.asar'),str(dest/'app')],check=True)
 native=next((dest/'Resources').rglob('beeper_client_sdk_napi_binding.node'))
 run('beeper-native-go',['inspect-go-binary',native,'--include-string-literals','--max-input-bytes','268435456','--max-report-bytes','33554432','--detail','complete'],600)
 run('beeper-4.3.366',['analyze-javascript-application',dest/'app','--source-path','build/main/index-DQJevSqT.mjs','--semantic-analysis','structure-only','--detail','summary','--evidence_output',OUT/'beeper-4.3.366-bundle.json'],600)
 for ver in ['4.1.169','4.1.186']:
  src=PACK/f'Beeper-{ver}-arm64-mac.zip';app=EXT/f'beeper-{ver}'
  with zipfile.ZipFile(src) as z:
   for n in z.namelist():
    prefix='Beeper Desktop.app/Contents/Resources/app/'
    if n.startswith(prefix) and not n.endswith('/'):
     p=app/n[len(prefix):];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(z.read(n))
  native_old=next(app.rglob('*.node'))
  candidates=[p for p in app.rglob('*.node') if 'beeper-client-sdk' in str(p)]
  if candidates:run('beeper-'+ver+'-go',['inspect-go-binary',candidates[0],'--max-input-bytes','268435456','--detail','complete'],600)
  # Select package metadata and entry point; archive-wide byte search below covers Reddit candidates.
  run('beeper-'+ver,['analyze-javascript-application',app,'--source-path','build/main/index.mjs','--semantic-analysis','structure-only','--detail','summary','--evidence_output',OUT/f'beeper-{ver}-bundle.json'],600)
 with zipfile.ZipFile(PACK/'BeeperDesktop.dxt') as z:z.extractall(EXT/'beeper-dxt')
 run('beeper-dxt',['analyze-javascript-application',EXT/'beeper-dxt','--semantic-analysis','structure-only','--detail','summary','--evidence_output',OUT/'beeper-dxt-bundle.json'],600)
 scans=[]
 for p in EXT.rglob('*'):
  if not p.is_file() or p.suffix not in ['.js','.mjs','.json','.node']:continue
  data=p.read_bytes();matches=list(re.finditer(b'reddit|fi\\.mau\\.reddit|reddit_session|oauth\\.reddit|gql-fed|gql-realtime',data,re.I))
  if matches:scans.append({'file':str(p.relative_to(EXT)),'sha256':hashlib.sha256(data).hexdigest(),'size':len(data),'count':len(matches),'hits':[{'offset':m.start(),'text':data[max(0,m.start()-120):m.end()+300].decode('utf8','replace')} for m in matches[:1500]]})
 (OUT/'beeper-reddit-strings.json').write_text(json.dumps(scans,indent=2))
# Save extracted sources only where needed for reproducibility; packages remain private release assets.
(OUT/'runtime.json').write_text(json.dumps({'node':subprocess.check_output(['node','-v'],text=True).strip(),'rea':'7.0.0','java_home':os.environ.get('JAVA_HOME'),'run_id':os.environ.get('GITHUB_RUN_ID')},indent=2))
if any(r['exit_code'] for r in results):sys.exit(1)
