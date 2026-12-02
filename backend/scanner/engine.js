import { RULES } from './rules/index.js';
import { sortFindings,summarise } from './classifier.js';
import { demoInventory } from './demo.js';
const GLOBAL=new Set(['iam','s3']);
const NAMES={s3:'S3 buckets',iam:'IAM identities',ec2:'Security groups',instances:'EC2 instances',rds:'RDS databases',ebs:'EBS volumes',ebsDefaults:'EBS defaults',snapshots:'EBS snapshots',cloudtrail:'CloudTrail trails',vpc:'VPC networks'};
const IDS={s3:'name',iam:'name',ec2:'GroupId',instances:'InstanceId',rds:'DBInstanceIdentifier',ebs:'VolumeId',snapshots:'SnapshotId',cloudtrail:'Name',vpc:'VpcId'};
export const evaluate=(service,data)=>RULES[service].flatMap(rule=>rule(data));
function inventory(service,data,region){const rows=service==='iam'?[{name:'root'},...data.users]:Array.isArray(data)?data:[{name:'regional default'}];return rows.map(x=>({service:NAMES[service],resource:String(x[IDS[service]||'name']??'unknown'),region}));}
export async function runScan(config={},services=Object.keys(RULES),options={}){
 const start=Date.now(), mode=options.mode??'live', regions=[...new Set(options.regions??[config.region??'ap-south-1'])];
 const collectors=mode==='demo'?null:options.collectors??(await import('./collector.js')).COLLECTORS;
 const findings=[],errors={},coverage=[],resources=[];let account=mode==='demo'?'demo':options.account??null;
 if(mode==='live'&&!options.collectors){try{const {identify}=await import('./auth.js');account=await identify({...config,region:regions[0]});}catch(e){errors.authentication=e.message;}}
 for(const service of services){for(const region of GLOBAL.has(service)?['global']:regions){
  const key=`${service}:${region}`, problems=[];const record=(label,message)=>problems.push({label,message});
  try{if(errors.authentication)throw Error('AWS identity verification failed');const actualRegion=region==='global'?regions[0]:region;const data=mode==='demo'?demoInventory(actualRegion)[service]:await collectors[service]({...config,region:actualRegion},record);
   const items=inventory(service,data,region);resources.push(...items);findings.push(...evaluate(service,data).map(f=>({...f,region})));
   coverage.push({service:NAMES[service],region,status:problems.length?'partial':'complete',resources:items.length,errors:problems});
  }catch(e){record(service,e.message);coverage.push({service:NAMES[service],region,status:'failed',resources:null,errors:problems});}
  if(problems.length)errors[key]=problems.map(x=>`${x.label}: ${x.message}`).join('; ');
 }}
 const sorted=sortFindings(findings),summary=summarise(sorted),complete=coverage.length>0&&coverage.every(x=>x.status==='complete');
 const score=complete?Math.max(0,100-10*summary.Critical-5*summary.High-2*summary.Medium-summary.Low):null;
 return {started_at:new Date(start).toISOString(),duration_s:+((Date.now()-start)/1000).toFixed(2),mode,regions,account,findings:sorted,summary,errors,coverage,resources,status:complete?'complete':coverage.some(c=>c.status!=='failed')?'partial':'failed',score};
}
export const findingKey=f=>JSON.stringify([f.rule_id,f.service,f.resource,f.region??'']);
export function compareScans(current,previous){if(!previous||current.status!=='complete'||previous.status!=='complete'||!current.account||current.account!==previous.account||current.mode!==previous.mode||[...current.regions].sort().join()!==[...previous.regions].sort().join())return null;const a=new Map(current.findings.map(f=>[findingKey(f),f])),b=new Map(previous.findings.map(f=>[findingKey(f),f]));return {previous_id:previous.id,new:[...a].filter(([k])=>!b.has(k)).map(([,f])=>f),resolved:[...b].filter(([k])=>!a.has(k)).map(([,f])=>f),unchanged:[...a.keys()].filter(k=>b.has(k)).length};}
