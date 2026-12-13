import {readFileSync} from 'node:fs';
import {createHash,verify,createPublicKey,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
const read = name => readFileSync(name);
const json = name => JSON.parse(read('v1/'+name+'.json'));
const hash = b => createHash('sha256').update(b).digest('hex');
const canonical = x => x===null || typeof x!=='object' ? JSON.stringify(x) :
  Array.isArray(x) ? '['+x.map(canonical).join(',')+']' :
  '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
const cert = json('certificate'), proof = json('proof'), trust = json('trust'), log = json('snapshot');
const c = log.checkpoint;
assert.equal(c.network,trust.network);
assert.equal(c.size,1);
assert.equal(cert.proof.verificationMethod,cert.statement.issuer.keyId);
assert.equal(cert.proof.type,'Ed25519');
assert(verify(null,Buffer.from(canonical(cert.statement)),read('v1/agency.pem'),Buffer.from(cert.proof.signature,'base64url')));
const digest = hash(canonical(cert));
assert.deepEqual(log.entries,[digest]);
assert.equal(c.root,hash(Buffer.from('00'+digest,'hex')));
assert.deepEqual(proof,{checkpoint:c,operator:log.operator,witness:log.witness,index:0,path:[]});
assert(!createPublicKey(trust.operatorPem).equals(createPublicKey(trust.witnessPem)));
for(const [key,signature,prior] of [[trust.operatorPem,log.operator,null],[trust.witnessPem,log.witness,log.operator]]){
  const bytes = Buffer.from(JSON.stringify(['forrill/log/v1',c.network,c.size,c.root,c.issuedAt,prior]));
  assert.equal(createPublicKey(key).asymmetricKeyType,'ed25519');
  assert(verify(null,bytes,key,Buffer.from(signature,'base64url')));
}
assert.equal(new X509Certificate(read('sigstore-root.pem')).fingerprint256,'2A:CA:8F:EA:5D:3C:E4:8B:01:CC:77:07:62:93:C2:80:E6:C2:3F:FE:44:03:47:57:EE:78:33:CA:9F:45:D6:33');
execFileSync(process.env.OPENSSL || 'openssl',['ts','-verify','-data','v1/snapshot.json','-in','v1/snapshot.tsr','-CAfile','sigstore-root.pem'],{stdio:'inherit'});
console.log('Verified synthetic genesis and Sigstore timestamp',hash(read('v1/snapshot.json')));
