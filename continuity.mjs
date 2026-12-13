import {readdirSync,readFileSync,existsSync} from 'node:fs';
import {createHash,createPublicKey,verify,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';

const json = path => JSON.parse(readFileSync(path,'utf8'));
const rootCert = new X509Certificate(readFileSync('sigstore-root.pem'));
assert.equal(rootCert.fingerprint256,'2A:CA:8F:EA:5D:3C:E4:8B:01:CC:77:07:62:93:C2:80:E6:C2:3F:FE:44:03:47:57:EE:78:33:CA:9F:45:D6:33');
function tree(leaves) {
  const h = createHash('sha256');
  if (leaves.length===1) return h.update(Buffer.from('00'+leaves[0],'hex')).digest();
  const k=2**Math.floor(Math.log2(leaves.length-1));
  return h.update(Buffer.from([1])).update(tree(leaves.slice(0,k))).update(tree(leaves.slice(k))).digest();
}
for (const network of existsSync('logs') ? readdirSync('logs') : []) {
  assert.match(network,/^[a-z][a-z0-9-]{0,63}$/);
  const dir='logs/'+network;
  const trust=json(dir+'/trust.json');
  assert.equal(trust.network,network);
  const op=createPublicKey(trust.operatorPem), witness=createPublicKey(trust.witnessPem);
  assert(!op.equals(witness));
  for (const key of [op,witness]) assert.equal(key.asymmetricKeyType,'ed25519');
  let prior=[];
  const versions=readdirSync(dir).filter(x=>x!=='trust.json').sort();
  assert(versions.length);
  for (const [i,version] of versions.entries()) {
    assert.equal(version,String(i+1).padStart(6,'0'));
    const base=dir+'/'+version+'/snapshot';
    const log=json(base+'.json'), c=log.checkpoint;
    assert.equal(c.network,network);
    assert(Array.isArray(log.entries) && log.entries.length>prior.length);
    assert(log.entries.every(x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x)));
    assert.deepEqual(log.entries.slice(0,prior.length),prior);
    assert.equal(c.size,log.entries.length);
    assert.equal(c.root,tree(log.entries).toString('hex'));
    for (const [key,sig,other] of [[op,log.operator,null],[witness,log.witness,log.operator]]) {
      const bytes=Buffer.from(JSON.stringify(['forrill/log/v1',network,c.size,c.root,c.issuedAt,other]));
      assert(verify(null,bytes,key,Buffer.from(sig,'base64url')));
    }
    execFileSync(process.env.OPENSSL || 'openssl',['ts','-verify','-data',base+'.json','-in',base+'.tsr','-CAfile','sigstore-root.pem'],{stdio:'inherit'});
    prior=log.entries;
    console.log('Accepted',base,c.root);
  }
}
