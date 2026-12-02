// Authentication: builds the shared client config. Prefer temporary read-only credentials.
import { fromIni, fromTemporaryCredentials } from "@aws-sdk/credential-providers";

export function buildConfig({ profile, region, roleArn } = {}) {
  const config = { region };
  if (profile) config.credentials = fromIni({ profile });
  // With no profile, the SDK uses its default chain (env vars, SSO, default profile).
  if (roleArn) {
    config.credentials = fromTemporaryCredentials({
      params: { RoleArn: roleArn, RoleSessionName: "cloud-misconfig-scanner", DurationSeconds: 3600 },
      ...(config.credentials ? { masterCredentials: config.credentials } : {}),
      clientConfig: { region },
    });
  }
  return config;
}

// Verify caller identity; this does not require additional IAM read permissions.
export async function identify(config){
 const {STSClient,GetCallerIdentityCommand}=await import('@aws-sdk/client-sts');
 const client=new STSClient(config);try{return (await client.send(new GetCallerIdentityCommand({}))).Account;}finally{client.destroy();}
}
