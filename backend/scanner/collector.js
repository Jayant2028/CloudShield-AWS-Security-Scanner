// Read-only AWS collection. Unknown fields remain unknown; failures are recorded.
import * as S3 from '@aws-sdk/client-s3';
import * as IAM from '@aws-sdk/client-iam';
import * as EC2 from '@aws-sdk/client-ec2';
import * as RDS from '@aws-sdk/client-rds';
import * as CT from '@aws-sdk/client-cloudtrail';
const msg=e=>`${e.name||'Error'}: ${e.message||e}`;
async function pages(client,Command,input,key,token='NextToken',outputToken=token){
 const all=[]; let next; const seen=new Set();
 do {const page=await client.send(new Command({...input,...(next?{[token]:next}:{})})); all.push(...(page[key]??[])); next=page[outputToken]; if(next&&seen.has(next))throw Error('Repeated pagination token'); if(next)seen.add(next);}while(next); return all;
}
function context(config,record){
 return { config, async read(label,fn,missing=[],fallback=null){try{return await fn();}catch(e){if(missing.includes(e.name))return fallback;record(label,msg(e));return undefined;}} };
}
export const GLOBAL_SERVICES = ['s3','iam'];
export const COLLECTORS={
 async s3(config,record){const c=new S3.S3Client({...config,followRegionRedirects:true});const {read}=context(config,record);try{
  const buckets=await pages(c,S3.ListBucketsCommand,{},'Buckets','ContinuationToken');const out=[];
  for(const {Name:name} of buckets){const input={Bucket:name};const get=(label,Command,field,missing=[],fallback=null)=>read(`${name}: ${label}`,async()=> (await c.send(new Command(input)))[field],missing,fallback);
   const grants=await get('ACL',S3.GetBucketAclCommand,'Grants');
   const public_access_block=await get('public access block',S3.GetPublicAccessBlockCommand,'PublicAccessBlockConfiguration',['NoSuchPublicAccessBlockConfiguration']);
   const policy=await get('policy status',S3.GetBucketPolicyStatusCommand,'PolicyStatus',['NoSuchBucketPolicy']);
   const versioning=await read(`${name}: versioning`,async()=> (await c.send(new S3.GetBucketVersioningCommand(input))).Status??'Disabled');
   const logging=await read(`${name}: logging`,async()=>Boolean((await c.send(new S3.GetBucketLoggingCommand(input))).LoggingEnabled));
   const ownership=await read(`${name}: ownership`,async()=> (await c.send(new S3.GetBucketOwnershipControlsCommand(input))).OwnershipControls?.Rules?.[0]?.ObjectOwnership??'Unknown',['OwnershipControlsNotFoundError','NoSuchOwnershipControls'],'ObjectWriter');
   out.push({name,grants,public_access_block,policy_is_public:policy===null?false:policy?.IsPublic,versioning,logging,ownership});
  }return out;
 }finally{c.destroy();}},
 async iam(config,record){const c=new IAM.IAMClient(config);const {read}=context(config,record);try{
  const summary=await read('account summary',async()=> (await c.send(new IAM.GetAccountSummaryCommand({}))).SummaryMap);
  const password=await read('password policy',async()=> (await c.send(new IAM.GetAccountPasswordPolicyCommand({}))).PasswordPolicy,['NoSuchEntity','NoSuchEntityException']);
  const raw=await pages(c,IAM.ListUsersCommand,{},'Users','Marker');const users=[];
  for(const {UserName:name} of raw){const input={UserName:name};const mfa=await read(`${name}: MFA`,()=>pages(c,IAM.ListMFADevicesCommand,input,'MFADevices','Marker'));const login=await read(`${name}: login profile`,async()=>Boolean((await c.send(new IAM.GetLoginProfileCommand(input))).LoginProfile),['NoSuchEntity','NoSuchEntityException'],false);const keys=await read(`${name}: access keys`,()=>pages(c,IAM.ListAccessKeysCommand,input,'AccessKeyMetadata','Marker'));users.push({name,has_mfa:mfa===undefined?undefined:mfa.length>0,console_access:login,keys});}
  return {root_mfa_enabled:summary?.AccountMFAEnabled===undefined?undefined:summary.AccountMFAEnabled===1,root_keys:summary?.AccountAccessKeysPresent,password,users};
 }finally{c.destroy();}},
 async ec2(config){const c=new EC2.EC2Client(config);try{return await pages(c,EC2.DescribeSecurityGroupsCommand,{},'SecurityGroups');}finally{c.destroy();}},
 async instances(config){const c=new EC2.EC2Client(config);try{return (await pages(c,EC2.DescribeInstancesCommand,{},'Reservations')).flatMap(r=>r.Instances??[]).filter(i=>i.State?.Name!=='terminated');}finally{c.destroy();}},
 async ebs(config){const c=new EC2.EC2Client(config);try{return await pages(c,EC2.DescribeVolumesCommand,{},'Volumes');}finally{c.destroy();}},
 async ebsDefaults(config){const c=new EC2.EC2Client(config);try{return await c.send(new EC2.GetEbsEncryptionByDefaultCommand({}));}finally{c.destroy();}},
 async snapshots(config,record){const c=new EC2.EC2Client(config);const {read}=context(config,record);try{const snapshots=await pages(c,EC2.DescribeSnapshotsCommand,{OwnerIds:['self']},'Snapshots');for(const s of snapshots){s.public=await read(`${s.SnapshotId}: sharing`,async()=> (await c.send(new EC2.DescribeSnapshotAttributeCommand({SnapshotId:s.SnapshotId,Attribute:'createVolumePermission'}))).CreateVolumePermissions?.some(p=>p.Group==='all')??false);}return snapshots;}finally{c.destroy();}},
 async rds(config){const c=new RDS.RDSClient(config);try{return await pages(c,RDS.DescribeDBInstancesCommand,{},'DBInstances','Marker');}finally{c.destroy();}},
 async cloudtrail(config,record){const c=new CT.CloudTrailClient(config);const {read}=context(config,record);try{const {trailList=[]}=await c.send(new CT.DescribeTrailsCommand({includeShadowTrails:true}));const out=[];for(const t of trailList){const home=t.HomeRegion&&t.HomeRegion!==config.region?new CT.CloudTrailClient({...config,region:t.HomeRegion}):c;try{const IsLogging=await read(`${t.Name}: logging`,async()=> (await home.send(new CT.GetTrailStatusCommand({Name:t.TrailARN||t.Name}))).IsLogging);out.push({...t,IsLogging,KmsKeyId:t.KmsKeyId??null});}finally{if(home!==c)home.destroy();}}return out;}finally{c.destroy();}},
 async vpc(config){const c=new EC2.EC2Client(config);try{const vpcs=await pages(c,EC2.DescribeVpcsCommand,{},'Vpcs');const logs=await pages(c,EC2.DescribeFlowLogsCommand,{},'FlowLogs');return vpcs.map(v=>({...v,flowLogs:logs.some(l=>l.ResourceId===v.VpcId&&l.FlowLogStatus==='ACTIVE')}));}finally{c.destroy();}},
};
