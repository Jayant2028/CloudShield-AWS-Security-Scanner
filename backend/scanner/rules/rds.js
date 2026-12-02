import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('RDS-001','RDS','High','Database has a public endpoint','The instance is configured as publicly accessible; network rules determine reachability.','Use private subnets and disable public accessibility where possible.',rows(i=>i.PubliclyAccessible===true,'DBInstanceIdentifier')),
  check('RDS-002','RDS','High','Database storage not encrypted','RDS storage encryption is disabled.','Migrate using an encrypted snapshot or supported migration procedure.',rows(i=>i.StorageEncrypted===false,'DBInstanceIdentifier')),
  check('RDS-003','RDS','Medium','Automated backups disabled','Backup retention is set to zero.','Enable automated backups with retention appropriate to recovery requirements.',rows(i=>i.BackupRetentionPeriod===0,'DBInstanceIdentifier')),
  check('RDS-004','RDS','Low','Deletion protection disabled','The DB instance lacks deletion protection.','Enable deletion protection for persistent environments.',rows(i=>i.DeletionProtection===false,'DBInstanceIdentifier')),
  check('RDS-005','RDS','Medium','Minor version upgrades disabled','Automatic minor database version upgrades are disabled.','Enable automatic minor upgrades or establish a patching process.',rows(i=>i.AutoMinorVersionUpgrade===false,'DBInstanceIdentifier')),
  check('RDS-006','RDS','Low','Single availability zone','The instance is not configured for Multi-AZ failover.','Review resilience requirements and enable Multi-AZ where appropriate.',rows(i=>i.MultiAZ===false,'DBInstanceIdentifier')),
 ];
