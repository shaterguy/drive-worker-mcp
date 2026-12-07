import { createHash, createPrivateKey, createPublicKey, hkdfSync, sign } from 'node:crypto';
import type { Command } from './contracts.ts';
import { canonical } from './output.ts';

export const ROUND_PROOF_FIELD = 'KBSEC_ROUND_ORIGIN';
export const ROUND_COMMAND = 'python3 -B /data/data/com.termux/files/home/.local/share/kbsec-bridge/kbsec_ai.py execute-round';
export const REQUEST_PROOF_FIELD = 'KBSEC_REQUEST_ORIGIN';
export const REQUEST_COMMAND = 'python3 -B /data/data/com.termux/files/home/.local/share/kbsec-bridge/kbsec_ai.py execute-request';
export interface KbRoundOriginSigner {
  readonly publicKeyPem:string;
  readonly fingerprint:string;
  sign(body:Command,fileId:string,commandsFolderId:string):string;
}
export function deriveKbRoundOrigin(config:{secret:string;resource:string}):KbRoundOriginSigner {
  // Independent HKDF domain from cursor HMAC and Better Auth/JWT signing.
  // Both input and seed stay in this process. Only public material leaves it.
  const label='drive-worker-mcp/kb-manual-round/ed25519/v1\0'+config.resource;
  if (Buffer.byteLength(config.secret)<32 || Buffer.byteLength(label)>1024)
    throw Error('KB_ROUND_ORIGIN_CONFIG_INVALID');
  const seed=Buffer.from(hkdfSync('sha256',config.secret,'drive-worker-mcp/kb-manual-round/hkdf-sha256/v1',label,32));
  const der=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]);
  const key=(() => {
    try {return createPrivateKey({key:der,format:'der',type:'pkcs8'});}
    finally {seed.fill(0);der.fill(0);}
  })();
  const publicKey=createPublicKey(key);
  const spki=publicKey.export({type:'spki',format:'der'});
  const publicKeyPem=publicKey.export({type:'spki',format:'pem'}).toString();
  const fingerprint=createHash('sha256').update(spki).digest('hex');
  return Object.freeze({publicKeyPem,fingerprint,sign(body:Command,fileId:string,commandsFolderId:string) {
    const statement=canonical({schema:body.command===REQUEST_COMMAND?'kb-manual-publication-origin-v2':'kb-manual-publication-origin-v1',file_id:fileId,
      commands_folder_id:commandsFolderId,route:'manual',payload:body});
    return sign(null,Buffer.from(statement,'utf8'),key).toString('base64url');
  }});
}

export function kbRoundOriginStatus(origin:KbRoundOriginSigner, deployedFingerprint?:string) {
  // The public setting also acts as an enable gate. A secret or host change
  // cannot publish a new signature while both worker pins still use the old key.
  return Object.freeze({public_key_pem:origin.publicKeyPem, fingerprint:origin.fingerprint,
    enabled:typeof deployedFingerprint==='string' && deployedFingerprint===origin.fingerprint});
}
