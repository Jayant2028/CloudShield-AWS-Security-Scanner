import { randomBytes, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { database } from '../db/database.js';
const derive=promisify(scrypt), SESSION_MS=24*60*60*1000;
export const normalizeEmail=email=>typeof email==='string'?email.trim().toLowerCase():'';
const publicUser=row=>row?{id:row.id,name:row.name,email:row.email}:null;
export async function hashPassword(password){const salt=randomBytes(16);return `${salt.toString('hex')}:${(await derive(password,salt,64)).toString('hex')}`;}
export async function verifyPassword(password,hash){const [salt,stored]=hash.split(':');const expected=Buffer.from(stored,'hex');const actual=await derive(password,Buffer.from(salt,'hex'),64);return expected.length===actual.length&&timingSafeEqual(expected,actual);}
export async function register({name,email,password}={}){
 name=typeof name==='string'?name.trim():'';email=normalizeEmail(email);
 if(name.length<2||name.length>100||email.length>254||!/^\S+@[^\s@]+\.[^\s@]+$/.test(email)||typeof password!=='string'||password.length<10||password.length>128)throw Object.assign(Error('Enter a name, valid email and password of 10–128 characters.'),{status:400});
 const hash=await hashPassword(password);try{const id=database().prepare('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)').run(name,email,hash).lastInsertRowid;return {id:Number(id),name,email};}catch(e){if(e.message.includes('UNIQUE constraint failed'))throw Object.assign(Error('An account with this email already exists.'),{status:409});throw e;}
}
export async function login({email,password}={}){
 const row=database().prepare('SELECT * FROM users WHERE email=?').get(normalizeEmail(email));
 if(typeof password!=='string'||password.length>128)return null;
 const dummy='00000000000000000000000000000000:'+ '00'.repeat(64);
 const ok=await verifyPassword(password,row?.password_hash??dummy);return ok?publicUser(row):null;
}
const digest=token=>createHash('sha256').update(token).digest('hex');
export function createSession(userId){const token=randomBytes(32).toString('hex'),db=database();db.prepare('DELETE FROM sessions WHERE expires_at<=?').run(Date.now());db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(digest(token),userId,Date.now()+SESSION_MS);return token;}
const validToken=token=>typeof token==='string'&&/^[0-9a-f]{64}$/.test(token);
export function sessionUser(token){if(!validToken(token))return null;return publicUser(database().prepare('SELECT users.id,users.name,users.email FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?').get(digest(token),Date.now()));}
export function deleteSession(token){if(validToken(token))database().prepare('DELETE FROM sessions WHERE token_hash=?').run(digest(token));}
export function findUser(email){return publicUser(database().prepare('SELECT id,name,email FROM users WHERE email=?').get(normalizeEmail(email)));}
