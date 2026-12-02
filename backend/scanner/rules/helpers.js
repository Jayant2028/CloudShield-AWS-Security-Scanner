// Checks evaluate known values only. Missing permissions must never become findings.
import { finding } from '../models.js';
export const world = p => (p.IpRanges ?? []).some(x=>x.CidrIp==='0.0.0.0/0') || (p.Ipv6Ranges ?? []).some(x=>x.CidrIpv6==='::/0');
export const tcp = (p,port) => p.IpProtocol==='-1' || ((p.IpProtocol==='tcp'||p.IpProtocol==='6') && p.FromPort<=port && p.ToPort>=port);
export const check = (id, service, severity, title, description, remediation, select) => Object.assign(data=>select(data).map(resource=>finding(id,service,resource,title,severity,description,remediation)),{id,service,severity,title,description,remediation});
export const rows = (predicate,key) => data=>data.filter(predicate).map(x=>String(x[key]));
export const one = (predicate,name) => data=>predicate(data)?[name]:[];
export const group = pred => rows(pred,'GroupId');
export const iamUsers = pred=>data=>data.users.filter(pred).map(u=>u.name);
export const blockKeys=['BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets'];
export const publicAcl = b=>b.grants?.some(g=>['http://acs.amazonaws.com/groups/global/AllUsers','http://acs.amazonaws.com/groups/global/AuthenticatedUsers'].includes(g.Grantee?.URI));
