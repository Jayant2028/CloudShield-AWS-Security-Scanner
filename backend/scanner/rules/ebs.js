import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [check('EBS-001','EBS','Medium','Volume is not encrypted','EBS volume encryption is disabled.','Create an encrypted replacement volume using a snapshot and plan migration.',rows(v=>v.Encrypted===false,'VolumeId'))];
