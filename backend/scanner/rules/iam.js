import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('IAM-001','IAM','Critical','Root account has no MFA','Root is not protected by MFA.','Enable root MFA and avoid routine root usage.',one(d=>d.root_mfa_enabled===false,'root')),
  check('IAM-002','IAM','High','Console user has no MFA','A console user has no registered MFA device.','Register MFA and enforce it where appropriate.',iamUsers(u=>u.console_access===true&&u.has_mfa===false)),
  check('IAM-003','IAM','Critical','Root access key exists','A root access key is present.','Review and remove root access keys; use scoped roles instead.',one(d=>d.root_keys>0,'root')),
  check('IAM-004','IAM','Medium','Password length below 14','IAM password policy does not require at least 14 characters.','Set a minimum password length of at least 14.',one(d=>d.password!==undefined&&(d.password?.MinimumPasswordLength??8)<14,'account password policy')),
  check('IAM-005','IAM','Low','Password reuse prevention below 24','IAM password policy does not prevent reuse of 24 previous passwords.','Configure password reuse prevention to 24 where appropriate.',one(d=>d.password!==undefined&&(d.password?.PasswordReusePrevention??0)<24,'account password policy')),
  check('IAM-006','IAM','Medium','Active access key older than 90 days','Long-lived IAM keys increase exposure if compromised.','Prefer temporary credentials; review and rotate long-lived keys.',iamUsers(u=>u.keys?.some(k=>k.Status==='Active'&&Date.now()-new Date(k.CreateDate).getTime()>90*86400000))),
  check('IAM-007','IAM','Low','Multiple active access keys','The user has more than one active access key.','Review whether both keys are needed; deactivate obsolete keys safely.',iamUsers(u=>u.keys?.filter(k=>k.Status==='Active').length>1)),
 ];
