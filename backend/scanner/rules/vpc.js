import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [check('VPC-001','VPC','Low','VPC has no active VPC-level flow log','No active flow log is attached directly to this VPC. Subnet or interface logs may exist.','Evaluate VPC-level flow logs for network visibility and cost.',rows(v=>v.flowLogs===false,'VpcId'))];
