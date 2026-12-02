import {world,tcp,check,rows,one,group,iamUsers,blockKeys,publicAcl} from './helpers.js';
export default [
  check('EC2-001','EC2','High','SSH or RDP open to the internet','A security group permits public TCP administrative access.','Restrict port 22/3389 to trusted sources or use Session Manager.',group(g=>g.IpPermissions?.some(p=>world(p)&&(tcp(p,22)||tcp(p,3389))))),
  check('EC2-002','EC2','High','Database port open to the internet','Public ingress permits a common database port.','Restrict database ingress to application security groups.',group(g=>g.IpPermissions?.some(p=>world(p)&&[1433,1521,3306,5432,6379,27017].some(n=>tcp(p,n))))),
  check('EC2-003','EC2','Critical','All protocols open to the internet','Public ingress allows all IP protocols and ports.','Remove the unrestricted rule and allow only required traffic.',group(g=>g.IpPermissions?.some(p=>world(p)&&p.IpProtocol==='-1'))),
  check('EC2-004','EC2','Medium','Default security group has rules','A default VPC security group allows inbound or outbound traffic.','Use dedicated security groups and restrict the default group.',group(g=>g.GroupName==='default'&&((g.IpPermissions?.length??0)+(g.IpPermissionsEgress?.length??0)>0))),
 ];
