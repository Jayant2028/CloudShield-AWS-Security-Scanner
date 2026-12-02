import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [check('EBS-002','EBS','Medium','Default EBS encryption disabled','New EBS volumes may be created without encryption.','Enable EBS encryption by default in this region.',one(d=>d.EbsEncryptionByDefault===false,'regional default'))];
