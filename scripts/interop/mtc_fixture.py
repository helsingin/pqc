"""Private fixture preparation for the pinned experimental Chromium MTC harness."""
import json,subprocess,base64,datetime,time,re,os

def prepare(out, source, demo, key_source):
 out.mkdir(exist_ok=True,mode=0o700)
 def run(*args):return subprocess.check_output([str(x) for x in args],stderr=subprocess.PIPE,timeout=300)
 keys=json.loads(run('go','run',key_source))
 # Protobuf field numbers pinned to Chromium 156.0.8078.129
 # net/cert/{mtc_config,signer_set,timestamp,duration}.proto.
 # Test fixture only; not a general protobuf implementation.
 def var(n):
  b=bytearray()
  while n>127:b.append((n&127)|128);n>>=7
  b.append(n);return bytes(b)
 def integer(i,n):return var(i<<3)+var(n)
 def field(i,b):
  if isinstance(b,str):b=b.encode()
  return var((i<<3)|2)+var(len(b))+b
 def timestamp(n):return integer(1,n)
 def key(name):
  private,public=[base64.b64decode(v) for v in keys[name]]
  (out/(name+'.key')).write_bytes(b'-----BEGIN PRIVATE KEY-----\n'+base64.encodebytes(private)+b'-----END PRIVATE KEY-----\n')
  os.chmod(out/(name+'.key'),0o600)
  return private,public
 ca,ca_pub=key('ca');mirror,mirror_pub=key('mirror');leaf,leaf_pub=key('leaf')
 now=int(time.time());stamp=lambda n:datetime.datetime.fromtimestamp(n,datetime.timezone.utc).isoformat().replace('+00:00','Z')
 base=json.loads((source/'demo/mtc.json').read_text())
 base['Version']='plants-05'
 base['Cosigners']=[{'CosignerID':id,'SignatureAlgorithm':'mldsa44','PrivateKey':base64.b64encode(k).decode()} for id,k in [('32473.1',ca),('32473.2.2',mirror)]]
 base['CACert']['NotBefore']=stamp(now-86400);base['CACert']['NotAfter']=stamp(now+7*86400)
 entry={'PublicKey':base64.b64encode(leaf_pub).decode(),'NotBefore':stamp(now-3600),'NotAfter':stamp(now+86400),'DNSNames':['mtc.example.com'],'KeyUsage':['DigitalSignature'],'ExtKeyUsage':['ServerAuth'],'Certificates':[{'SubtreeStart':0,'SubtreeEnd':4,'Cosigners':['32473.1','32473.2.2']},{'SubtreeStart':0,'SubtreeEnd':4,'Cosigners':['32473.1','32473.2.2'],'BitFlipProof':True},{'SubtreeStart':0,'SubtreeEnd':4,'Cosigners':['32473.1']}]}
 expired=dict(entry,NotBefore=stamp(now-2*86400),NotAfter=stamp(now-3600),Certificates=[entry['Certificates'][0]])
 base['Entries']=[entry,expired,{'Null':True},{'Null':True}]
 config=out/'config.json';config.write_text(json.dumps(base));os.chmod(config,0o600)
 run(demo,'generate','-config',config,'-out',out/'certs')
 for p in (out/'certs').glob('cert_*.pem'):
  b=re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',p.read_bytes(),re.S);p.write_bytes(b[0]+b'\n')
 def signer(id,name,pub,kind):
  state=integer(1,3)+field(2,timestamp(now-10*86400))
  operator=field(1,name)+field(2,timestamp(now-10*86400))
  # Chromium passes these bytes to ParsePublicKey: DER SubjectPublicKeyInfo.
  s=field(1,name)+field(2,id)+field(3,state)+field(4,operator)+field(5,pub)+integer(7,kind)+integer(8,1)+integer(14,1)
  if kind==1:s+=field(9,integer(1,7*86400))+integer(12,9999)+integer(13,1)
  return s
 ss=field(1,timestamp(now))+field(2,'pqc-local-test')+integer(3,1)
 ss+=field(4,field(1,'pqc-test-ca'))+field(4,field(1,'pqc-test-mirror'))
 ss+=field(5,signer('32473.1','pqc-test-ca',ca_pub,1))+field(6,signer('32473.2.2','pqc-test-mirror',mirror_pub,2))
 (out/'mtc_config.pb').write_bytes(field(1,ss)+integer(2,0))
 (out/'metadata.json').write_text(json.dumps({'signer_set_timestamp':now,'wire_version':'plants-05'}))
