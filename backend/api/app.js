import express from 'express';
import { identify } from '../scanner/auth.js';
import { register,login,createSession,sessionUser,deleteSession,findUser } from '../security/accounts.js';
import { credentialStatus,validateCredentials,saveCredentials,userConfig,removeCredentials,regionOK } from '../security/credentials.js';
import { runScan } from '../scanner/engine.js';
import { RULE_CATALOG } from '../scanner/rules/index.js';
import { getScan,listScans,saveScan } from '../scanner/storage.js';
import { WRITERS } from '../scanner/reporting/index.js';
import { DEFAULT_REGION } from '../config/settings.js';
const cookieName='cloudshield_session';
const cookieOptions={httpOnly:true,sameSite:'strict',secure:process.env.SCANNER_SECURE_COOKIE==='1',path:'/api'};
const token=req=>req.headers.cookie?.split(';').map(x=>x.trim()).find(x=>x.startsWith(cookieName+'='))?.slice(cookieName.length+1);
const wrap=fn=>(req,res,next)=>Promise.resolve().then(()=>fn(req,res)).catch(next);
// Local deployment: bounded rate limit for password operations, independent of email address.
function authLimiter(){let count=0,until=0;return (_req,res,next)=>{if(Date.now()>=until){count=0;until=Date.now()+15*60*1000;}if(++count>40)return res.status(429).json({error:'Too many authentication attempts. Try again later.'});next();};}
export function createApp(){
 const app=express();app.disable('x-powered-by');app.use(express.json({limit:'16kb'}));
 // Local-only by default. Reject browser requests from unexpected origins.
 const origins=new Set((process.env.SCANNER_ORIGINS||'http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000,http://localhost:4173,http://127.0.0.1:4173').split(','));
 app.use('/api',(req,res,next)=>{if(req.headers.origin&&!origins.has(req.headers.origin))return res.status(403).json({error:'Origin not allowed'});res.set('Cache-Control','no-store');next();});
 app.get('/api/health',(_req,res)=>res.json({status:'ok',authRequired:true,defaultRegion:DEFAULT_REGION,aiAvailable:!!(process.env.SCANNER_AI_URL&&process.env.SCANNER_AI_KEY&&process.env.SCANNER_AI_MODEL)}));
 const limitAuth=authLimiter();
 const issue=(req,res,user,status=200)=>{deleteSession(token(req));res.cookie(cookieName,createSession(user.id),{...cookieOptions,maxAge:86400000});res.status(status).json(user);};
 app.post('/api/auth/register',limitAuth,wrap(async(req,res)=>issue(req,res,await register(req.body||{}),201)));
 app.post('/api/auth/login',limitAuth,wrap(async(req,res)=>{const user=await login(req.body||{});if(!user)return res.status(401).json({error:'Invalid email or password'});issue(req,res,user);}));
 app.use('/api',(req,res,next)=>{const user=sessionUser(token(req));if(!user)return res.status(401).json({error:'Please sign in'});req.user=user;next();});
 app.get('/api/auth/me',(req,res)=>res.json(req.user));
 app.post('/api/auth/logout',(req,res)=>{deleteSession(token(req));res.clearCookie(cookieName,cookieOptions);res.json({ok:true});});
 app.get('/api/rules',(_req,res)=>res.json(RULE_CATALOG));
 app.get('/api/credentials',(req,res)=>res.json(credentialStatus(req.user.id)));
 app.put('/api/credentials',wrap(async(req,res)=>{const config=validateCredentials(req.body||{});let account;try{account=await identify(config);if(!account)throw Error('Missing AWS account');}catch{throw Object.assign(Error('AWS could not verify these credentials. Check the keys, session token, region and internet connection.'),{status:400});}res.json(saveCredentials(req.user.id,config,account));}));
 app.delete('/api/credentials',(req,res)=>{removeCredentials(req.user.id);res.json({configured:false});});
 app.get('/api/connection',wrap(async(req,res)=>{const status=credentialStatus(req.user.id);if(!status.configured)return res.json({connected:false,region:DEFAULT_REGION,error:'Connect credentials in AWS settings first.'});try{const config=userConfig(req.user.id),account=await identify(config);res.json({connected:true,account,region:config.region});}catch{res.json({connected:false,region:status.region,error:'AWS identity verification failed. Update credentials or check your connection.'});}}));
 app.get('/api/scans',(req,res)=>{const limit=Math.min(100,Math.max(1,Number(req.query.limit)||50)),offset=Math.max(0,Number(req.query.offset)||0);res.json(listScans(Math.floor(limit),Math.floor(offset),req.user.id));});
 app.get('/api/scans/:id',(req,res)=>{const scan=getScan(Number(req.params.id),req.user.id);return scan?res.json(scan):res.status(404).json({error:'Scan not found'});});
 app.get('/api/scans/:id/report/:format',(req,res)=>{const scan=getScan(Number(req.params.id),req.user.id),format=req.params.format;if(!scan||!Object.hasOwn(WRITERS,format))return res.status(404).json({error:'Report not found'});const mime={json:'application/json',csv:'text/csv',html:'text/html',pdf:'application/pdf'}[format];res.set('Content-Type',format==='pdf'?mime:mime+'; charset=utf-8');res.set('Content-Disposition',`attachment; filename="scan-${scan.id}.${format}"`);res.send(WRITERS[format](scan));});
 const scanning=new Set();
 async function execute(userId,mode,regions){if(scanning.has(userId))throw Object.assign(Error('A scan is already running'),{status:409});scanning.add(userId);try{const config=mode==='demo'?{region:regions[0]}:{...userConfig(userId),region:regions[0]};const result=await runScan(config,undefined,{mode,regions});result.id=saveScan(result,userId);return result;}finally{scanning.delete(userId);}}
 app.post('/api/scans',wrap(async(req,res)=>{const mode=req.body?.mode??'demo',regions=req.body?.regions??[req.body?.region??credentialStatus(req.user.id).region??DEFAULT_REGION];if(!['demo','live'].includes(mode)||!Array.isArray(regions)||!regions.length||regions.length>8||!regions.every(regionOK))return res.status(400).json({error:'Choose demo or live and 1–8 valid AWS regions'});res.status(201).json(await execute(req.user.id,mode,[...new Set(regions)]));}));
 // Optional AI explanations: sends public rule text only, never resource IDs, account IDs or credentials.
 app.post('/api/explain',async(req,res)=>{const rule=RULE_CATALOG.find(r=>r.id===req.body?.rule_id);if(!rule)return res.status(404).json({error:'Unknown rule'});const {SCANNER_AI_URL:url,SCANNER_AI_KEY:key,SCANNER_AI_MODEL:model}=process.env;if(!url||!key||!model)return res.json({source:'rule guide',text:`${rule.description}\n\nRecommended action: ${rule.remediation}\n\nVerify the change with a new scan. Review operational impact before applying changes.`});try{const endpoint=new URL(url);if(endpoint.protocol!=='https:')throw Error('AI URL must use HTTPS');const response=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${key}`},body:JSON.stringify({model,messages:[{role:'system',content:'Explain the supplied AWS security rule in plain language. Give safe verification and remediation guidance. Do not claim to have inspected any account or executed changes.'},{role:'user',content:JSON.stringify(rule)}],max_tokens:350}),signal:AbortSignal.timeout(25000)});if(!response.ok)throw Error(`AI provider returned ${response.status}`);const data=await response.json(),text=data.choices?.[0]?.message?.content;if(typeof text!=='string')throw Error('AI provider returned no explanation');res.json({source:'AI',text});}catch(e){res.status(502).json({error:e.message});}});
 // Optional, explicit local scheduling. No scans happen automatically unless configured.
 const hours=Number(process.env.SCANNER_SCHEDULE_HOURS||0),email=process.env.SCANNER_SCHEDULE_EMAIL;
 if(email&&Number.isFinite(hours)&&hours>=1&&hours<=596){const mode=process.env.SCANNER_SCHEDULE_MODE==='live'?'live':'demo';const timer=setInterval(()=>{const user=findUser(email);if(!user)return;const region=credentialStatus(user.id).region??DEFAULT_REGION;execute(user.id,mode,[region]).then(r=>console.log(`Scheduled ${mode} scan #${r.id}: ${r.status}`)).catch(()=>console.error('Scheduled scan failed. Check account settings.'));},hours*3600000);timer.unref();}
 app.use((err,_req,res,_next)=>{const status=err.status||500;if(status>=500)console.error('API request failed:',err.name);res.status(status).json({error:status>=500?'Server operation failed. Check the backend terminal and database configuration.':err.type==='entity.parse.failed'?'Invalid JSON request':err.message});});return app;
}
