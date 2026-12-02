import { parseArgs } from 'node:util';
import * as settings from './config/settings.js';
import { runScan } from './scanner/engine.js';
import { writeReports,WRITERS } from './scanner/reporting/index.js';
const [cmd,...rest]=process.argv.slice(2);
try {
 const {values:v}=parseArgs({args:rest,options:{profile:{type:'string'},region:{type:'string',multiple:true},mode:{type:'string',default:'live'},'role-arn':{type:'string'},out:{type:'string',default:settings.REPORT_DIR},format:{type:'string',multiple:true},host:{type:'string',default:'127.0.0.1'},port:{type:'string',default:'5000'}}});
 if(cmd==='scan'){
  const regions=v.region??[settings.DEFAULT_REGION];if(!['live','demo'].includes(v.mode)||regions.length>8||!regions.every(r=>/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(r)))throw Error('Use --mode demo|live and up to eight valid --region values');
  const formats=v.format??['html','json','csv','pdf'];if(formats.some(f=>!Object.hasOwn(WRITERS,f)))throw Error('Report formats: html, json, csv, pdf (repeat --format)');
  const config=v.mode==='demo'?{region:regions[0]}:(await import('./scanner/auth.js')).buildConfig({profile:v.profile,region:regions[0],roleArn:v['role-arn']});
  const result=await runScan(config,undefined,{mode:v.mode,regions});result.id=(await import('./scanner/storage.js')).saveScan(result);
  console.log(`Scan #${result.id}: ${result.mode} | ${result.status} | ${result.findings.length} findings`);for(const [sev,n] of Object.entries(result.summary))console.log(`  ${sev}: ${n}`);for(const [svc,err] of Object.entries(result.errors))console.log(`  ${svc}: ${err}`);writeReports(result,v.out,formats).forEach(p=>console.log(`Report: ${p}`));if(result.status!=='complete')process.exitCode=2;
 }else if(cmd==='serve'){
  if(!['localhost','127.0.0.1','::1'].includes(v.host))throw Error('CloudShield is a local-only application; use a loopback address.');
  const port=Number(v.port);if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid port');const {createApp}=await import('./api/app.js');createApp().listen(port,v.host,()=>console.log(`API on http://${v.host}:${port}`));
 }else{console.log('Usage: node main.js scan [--mode demo|live] [--profile P] [--region R] [--format html] [--role-arn ARN]\n       node main.js serve [--host H] [--port N]');if(cmd)process.exitCode=1;}
}catch(e){console.error(e.message);process.exitCode=1;}
