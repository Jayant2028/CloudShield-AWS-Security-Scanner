import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('CT-001','CloudTrail','High','No active trail detected','No trail is configured or every returned trail has logging disabled. CloudTrail event history may still exist.','Configure and enable a suitable multi-region trail.',one(t=>t.length===0||t.every(x=>x.IsLogging===false),'regional trail coverage')),
  check('CT-002','CloudTrail','Medium','Trail log validation disabled','Log file integrity validation is not enabled.','Enable CloudTrail log file validation.',rows(t=>t.LogFileValidationEnabled===false,'Name')),
  check('CT-003','CloudTrail','Medium','No multi-region trail detected','All returned trails are configured for single-region coverage.','Review organization-level logging and enable multi-region coverage.',one(t=>t.length>0&&t.every(x=>x.IsMultiRegionTrail===false),'regional trail coverage')),
  check('CT-004','CloudTrail','Low','Trail does not use a customer KMS key','The trail has no configured KMS key; default S3 encryption can still apply.','Evaluate SSE-KMS with a managed key policy for sensitive audit logs.',rows(t=>t.KmsKeyId===null,'Name')),
 ];
