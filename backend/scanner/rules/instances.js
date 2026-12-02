import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('EC2-005','EC2','High','IMDSv1 permitted','Instance metadata requests do not require IMDSv2 tokens.','Require IMDSv2 after checking application compatibility.',rows(i=>i.MetadataOptions?.HttpEndpoint==='enabled'&&i.MetadataOptions?.HttpTokens==='optional','InstanceId')),
  check('EC2-006','EC2','Low','Instance has public IPv4','A public address increases potential exposure; it does not prove internet reachability.','Review whether the instance needs a public address and restrict network access.',rows(i=>Boolean(i.PublicIpAddress),'InstanceId')),
 ];
