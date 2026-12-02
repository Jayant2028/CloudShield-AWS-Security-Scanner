import { randomBytes,createCipheriv,createDecipheriv } from 'node:crypto';
import { readFileSync,writeFileSync } from 'node:fs';
import { database } from '../db/database.js';
import { DB_PATH } from '../config/settings.js';
let master;
function encryptionKey(){
 if(master)return master;
 if(process.env.SCANNER_ENCRYPTION_KEY){const value=process.env.SCANNER_ENCRYPTION_KEY;if(!/^[a-fA-F0-9]{64}$/.test(value))throw Error('SCANNER_ENCRYPTION_KEY must contain 64 hex characters');master=Buffer.from(value,'hex');return master;}
 const path=`${DB_PATH}.key`;
 try{master=readFileSync(path);}catch(e){if(e.code!=='ENOENT')throw e;if(database().prepare('SELECT 1 FROM aws_credentials LIMIT 1').get())throw Error('Credential encryption key is missing. Restore the original key.');try{writeFileSync(path,randomBytes(32),{flag:'wx',mode:0o600});}catch(err){if(err.code!=='EEXIST')throw err;}master=readFileSync(path);}
 if(master.length!==32){master=undefined;throw Error('Invalid credential encryption key file');}return master;
}
export function encryptCredentials(userId,credentials){const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',encryptionKey(),iv);cipher.setAAD(Buffer.from(`cloudshield:${userId}`));const body=Buffer.concat([cipher.update(JSON.stringify(credentials),'utf8'),cipher.final()]);return [iv,cipher.getAuthTag(),body].map(x=>x.toString('base64')).join('.');}
export function decryptCredentials(userId,encrypted){const [iv,tag,body]=encrypted.split('.').map(x=>Buffer.from(x,'base64'));const cipher=createDecipheriv('aes-256-gcm',encryptionKey(),iv);cipher.setAAD(Buffer.from(`cloudshield:${userId}`));cipher.setAuthTag(tag);return JSON.parse(Buffer.concat([cipher.update(body),cipher.final()]).toString('utf8'));}
export const regionOK=r=>typeof r==='string'&&/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(r);
export function validateCredentials(body={}){const {accessKeyId,secretAccessKey,sessionToken,region}=body;if(typeof accessKeyId!=='string'||! /^[A-Z0-9]{16,128}$/.test(accessKeyId.trim())||typeof secretAccessKey!=='string'||! /^[A-Za-z0-9/+=]{40}$/.test(secretAccessKey.trim())||!regionOK(region)||(sessionToken!=null&&(typeof sessionToken!=='string'||sessionToken.length>8192)))throw Object.assign(Error('Enter a valid AWS access key, secret key and region. Include the session token for temporary credentials.'),{status:400});const credentials={accessKeyId:accessKeyId.trim(),secretAccessKey:secretAccessKey.trim()};if(sessionToken?.trim())credentials.sessionToken=sessionToken.trim();if(credentials.accessKeyId.startsWith('ASIA')&&!credentials.sessionToken)throw Object.assign(Error('Temporary AWS credentials require a session token.'),{status:400});return {region,credentials};}
export function credentialStatus(userId){const row=database().prepare('SELECT region,account,key_suffix,updated_at FROM aws_credentials WHERE user_id=?').get(userId);return row?{configured:true,...row}:{configured:false};}
export function saveCredentials(userId,config,account){const encrypted=encryptCredentials(userId,config.credentials);database().prepare(`INSERT INTO aws_credentials(user_id,encrypted,region,account,key_suffix) VALUES(?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET encrypted=excluded.encrypted,region=excluded.region,account=excluded.account,key_suffix=excluded.key_suffix,updated_at=CURRENT_TIMESTAMP`).run(userId,encrypted,config.region,account,config.credentials.accessKeyId.slice(-4));return credentialStatus(userId);}
export function userConfig(userId){const row=database().prepare('SELECT encrypted,region FROM aws_credentials WHERE user_id=?').get(userId);if(!row)throw Object.assign(Error('Connect your AWS credentials in AWS settings first.'),{status:400});return {region:row.region,credentials:decryptCredentials(userId,row.encrypted)};}
export function removeCredentials(userId){database().prepare('DELETE FROM aws_credentials WHERE user_id=?').run(userId);}
