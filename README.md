# CloudShield — Cloud Security Misconfiguration Scanner

A local, read-only AWS security posture assessment tool. Version 3.0 adds database-backed user accounts, sessions, per-user AWS connections and private assessment history to the Node.js, React, AWS SDK and SQLite project. No Python is required.

## Quick start (Windows / VS Code)

Use Node.js 22 LTS (22.13 or newer) and npm. Node’s built-in SQLite may display an experimental warning; no separate SQLite server or C++ build tools are required. Extract the ZIP into a **new folder**; do not copy over your previous project's `node_modules` folder. Open the inner `cloud-misconfig-scanner` folder in VS Code.

**Terminal 1 — backend**

```powershell
cd backend
npm install
npm test
npm run serve
```

The API listens on `http://127.0.0.1:5000`. `npm start` also works. Keep this terminal running.

**Terminal 2 — frontend** (new terminal starting in the project root)

```powershell
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**, select **Create an account**, enter your name, email and password (10 characters minimum), then select **Demo scan → Run assessment**. No AWS credentials are required in demo mode. The supplied Mumbai-region demonstration returns 22 simulated findings, 16 inventory records and 10 complete collection groups. Results are clearly marked as demo. You can download reports in PDF, HTML, CSV and JSON, filter findings, inspect inventory and compare completed assessments.

If the new terminal starts in `backend`, run `cd ../frontend` instead. Do not run both servers in the same terminal. Press Ctrl+C in each terminal when finished.

## Connect your AWS account

Only scan accounts you own or are authorized to assess. Use a least-privilege IAM identity, preferably temporary credentials. Do not use root keys.

1. Sign in to the website and select **AWS settings** in the sidebar.
2. Enter your AWS access key ID, secret access key, optional session token (required for temporary credentials), and default region such as `ap-south-1`.
3. Click **Verify and save credentials**. AWS STS verifies the identity before saving. If verification fails, existing saved credentials are unchanged.
4. If service access is denied, review `docs/readonly-policy.json` and attach the necessary read-only permissions using an authorized AWS administrator session.
5. Return to Overview, select **Live AWS**, choose regions, and click **Run assessment**. No PowerShell AWS configuration is needed for website scans. Each account uses only its own saved AWS credentials. You can replace or remove credentials under AWS settings.

Identity verification alone does not prove resource permissions. Temporary credentials expire; replace them when needed. Removing saved credentials does not revoke them in AWS or delete scan history.

The scanner only uses AWS read operations. It does not create resources or automatically apply remediation. AWS services may have applicable request/usage costs; do not create deliberately exposed cloud resources for demonstrations. The bundled demo is the safer way to demonstrate detection.

## Command-line interface

From `backend`:

```powershell
npm run demo
node main.js scan --profile readonly --region ap-south-1
node main.js scan --profile readonly --region ap-south-1 --region us-east-1 --format pdf
node main.js scan --mode demo --format html --format json
npm run test:integration
```

Default CLI exports: PDF, HTML, JSON and CSV in `backend/reports/`. Repeated `--region` values select up to eight regions; S3 and IAM collection runs once globally. The original optional `--role-arn` is supported by the CLI. A failed/partial CLI scan returns exit code 2 after saving its results. Invalid command/configuration returns 1. Tests do not need a live AWS account.

## Optional features

The defaults are intentionally local and safe: no background scans, no external AI requests and no remote binding.

**Accounts:** Registration and login are mandatory for the website. Sessions expire after 24 hours; sign out to revoke the current session. Passwords are salted and hashed using scrypt. The browser uses an HTTP-only, SameSite=Strict session cookie. This local educational application does not include email verification, password recovery, MFA or production deployment support. Do not expose it to the public internet.

**Scheduled assessments:** set an explicit interval (1–596 hours). Set the registered account email with SCANNER_SCHEDULE_EMAIL. The first scan runs after the interval, not immediately. By default the scheduler runs demo scans only; set `SCANNER_SCHEDULE_MODE=live` explicitly to schedule live scans. It runs only while the backend process is active.

```powershell
$env:SCANNER_SCHEDULE_EMAIL="your-registered-email@example.com"
$env:SCANNER_SCHEDULE_HOURS="24"
$env:SCANNER_SCHEDULE_MODE="demo"
npm run serve
```

**Optional AI explanation:** without provider configuration, the Explain button returns the local rule guide. For an OpenAI-compatible chat completions provider, set `SCANNER_AI_URL` to its full HTTPS chat completions endpoint, `SCANNER_AI_KEY` to its secret API key, and `SCANNER_AI_MODEL` to an available model, in the backend terminal before starting. Only static rule text is sent, never the account ID, resource IDs or AWS credentials. External AI is opt-in, may incur charges, and its suggestions should be checked. No external provider was tested in the supplied environment.

## Architecture and files

See [PROJECT_TREE.md](docs/PROJECT_TREE.md), [rules.md](docs/rules.md) and [verification.md](docs/verification.md).

- `backend/api/` — Express API, authenticated routes and scheduling.
- `backend/db/` — SQLite schema and migration.
- `backend/security/` — account authentication and encrypted AWS credentials.
- `backend/scanner/` — AWS collection, rule evaluation, demo fixtures, SQLite history, report writers.
- `frontend/src/` — React workspace, page components and API client.
- `docs/` — IAM policy, rule reference, structure, verification and original project synopsis.

## Database and secrets

The local SQLite database is `backend/scan_history.db`. It contains four tables: users, sessions, aws_credentials and scans. Passwords and session tokens are stored as hashes. AWS credentials are encrypted using AES-256-GCM; the generated 32-byte key is stored separately in `backend/scan_history.db.key` (or supplied by the administrator using SCANNER_ENCRYPTION_KEY as 64 hex characters). Back up the database and key securely; losing the key prevents decrypting the saved credentials. Restrict access to the backend folder. Database encryption protects credential fields, not the entire database; scan findings and account metadata are sensitive too. Do not publish either file or reports. The app is loopback-only; local HTTP is not appropriate for a public deployment.

Old v2 database rows and CLI results have no account owner and are intentionally not displayed to website users. CLI scans still use AWS CLI/environment credentials and generate standalone reports. Website scans, comparisons and report downloads are filtered by the authenticated owner. No migration assigns legacy data to a random new user. Use a new folder and register a new account; back up old data separately.

## Important limitations

This is an educational posture scanner, not a complete audit or compliance certification. It checks 33 defined conditions across S3, IAM, EC2, RDS, EBS, CloudTrail and VPC. S3 checks flag potential exposure rather than proving effective access; account-level controls, SCPs and network policies can change the actual risk. Some findings represent hardening/resilience recommendations rather than exploitable vulnerabilities. The weighted score is illustrative (100 minus 10/5/2/1 per severity, clamped to zero) and is withheld on partial scans. Scores from different accounts, regions or modes are not directly comparable. A disappearance may mean a resource was deleted, not necessarily fixed.

Live SDK calls, browser rendering, and installed-dependency integration tests still require verification on your machine. The source archive was created in an environment without npm registry access. All 10 dependency-free Node tests passed, including the new database/account tests; see verification notes. Email notifications, formal CIS certification, Terraform scanning, multi-cloud scanning and attack-path analysis are not included in this version.

## Troubleshooting

- `npm start` missing: ensure you are in the new backend directory; this version has both `start` and `serve`.
- SQLite warning: Node 22 may print an experimental SQLite warning; this is expected. Use Node 22.13 or later.
- `aws` not recognized: restart VS Code after installing AWS CLI.
- Port 5000 busy: start backend with `node main.js serve --port 5001` and set `$env:SCANNER_API_URL="http://127.0.0.1:5001"` in the frontend terminal before `npm run dev`.
- Port 5173 busy: stop the old Vite server. The new project uses a strict port to keep the origin allowlist predictable.
- AccessDenied: review the coverage errors, attach authorized read permissions from the updated policy and retry the scan. No server restart is normally required after IAM policy changes.
- API is not reachable: check both terminals; refresh the page after the backend starts.
