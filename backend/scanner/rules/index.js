import s3 from './s3.js';
import iam from './iam.js';
import ec2 from './ec2.js';
import instances from './instances.js';
import rds from './rds.js';
import ebs from './ebs.js';
import ebsDefaults from './ebsDefaults.js';
import snapshots from './snapshots.js';
import cloudtrail from './cloudtrail.js';
import vpc from './vpc.js';

export const RULES={s3,iam,ec2,instances,rds,ebs,ebsDefaults,snapshots,cloudtrail,vpc};
export const RULE_CATALOG = Object.values(RULES).flat().map(({id,service,severity,title,description,remediation})=>({id,service,severity,title,description,remediation}));
