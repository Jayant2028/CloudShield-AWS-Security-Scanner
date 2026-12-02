// Synthetic inventory. No AWS SDK or network calls are made in demo mode.
const publicIngress=(port)=>({IpProtocol:'tcp',FromPort:port,ToPort:port,IpRanges:[{CidrIp:'0.0.0.0/0'}]});
export function demoInventory(region){return {
 s3:[{name:'demo-assets',grants:[],public_access_block:null,policy_is_public:true,versioning:'Disabled',logging:false,ownership:'ObjectWriter'},{name:'demo-audit-archive',grants:[],public_access_block:{BlockPublicAcls:true,IgnorePublicAcls:true,BlockPublicPolicy:true,RestrictPublicBuckets:true},policy_is_public:false,versioning:'Enabled',logging:true,ownership:'BucketOwnerEnforced'}],
 iam:{root_mfa_enabled:true,root_keys:0,password:{MinimumPasswordLength:10,PasswordReusePrevention:10},users:[{name:'demo-developer',console_access:true,has_mfa:false,keys:[{Status:'Active',CreateDate:'2020-01-01'}]},{name:'demo-auditor',console_access:true,has_mfa:true,keys:[]}]},
 ec2:[{GroupId:`demo-sg-${region}`,GroupName:'web-admin',IpPermissions:[publicIngress(22),publicIngress(5432)]},{GroupId:'demo-sg-private',GroupName:'internal',IpPermissions:[]}],
 instances:[{InstanceId:'demo-web-01',MetadataOptions:{HttpEndpoint:'enabled',HttpTokens:'optional'},PublicIpAddress:'192.0.2.10'},{InstanceId:'demo-worker-01',MetadataOptions:{HttpEndpoint:'enabled',HttpTokens:'required'}}],
 rds:[{DBInstanceIdentifier:'demo-orders',PubliclyAccessible:true,StorageEncrypted:true,BackupRetentionPeriod:0,DeletionProtection:false,AutoMinorVersionUpgrade:true,MultiAZ:false}],
 ebs:[{VolumeId:'demo-vol-01',Encrypted:false},{VolumeId:'demo-vol-02',Encrypted:true}],ebsDefaults:{EbsEncryptionByDefault:false},snapshots:[{SnapshotId:'demo-snap-01',Encrypted:true,public:false}],
 cloudtrail:[{Name:'demo-audit',IsLogging:true,IsMultiRegionTrail:true,LogFileValidationEnabled:false,KmsKeyId:null}],vpc:[{VpcId:'demo-vpc-01',flowLogs:false}]
};}
