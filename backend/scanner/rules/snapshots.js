import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('EBS-003','EBS','Medium','Snapshot is not encrypted','An owned EBS snapshot is unencrypted.','Copy the snapshot with encryption and review retention.',rows(s=>s.Encrypted===false,'SnapshotId')),
  check('EBS-004','EBS','Critical','Snapshot shared publicly','The snapshot create-volume permission includes all AWS accounts.','Remove public sharing unless explicitly required and authorized.',rows(s=>s.public===true,'SnapshotId')),
 ];
