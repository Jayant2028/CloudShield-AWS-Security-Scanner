# Version 3 verification

Executed using Node 22.16.0:
- `npm test`: 10/10 tests passed, including account registration, password hashing, correct/incorrect login, duplicate accounts, hashed sessions, expiration, logout, encryption/decryption, user-specific credential storage, and scan ownership/comparison isolation.
- All backend JavaScript files passed `node --check`.
- `npm run demo`: 22 findings, complete status; generated all four report formats.

Not executed here: dependency installation (registry unavailable), full Express HTTP integration, browser rendering/build, and live AWS verification. Run `npm install` in both folders, then `npm test`, `npm run test:integration`, `npm run serve` in backend and `npm run build`, `npm run dev` in frontend.

Manual smoke test: register account A; run demo; sign out; register account B; verify B has no history or saved AWS credentials; sign in as A and check its history persists. Enter authorized AWS credentials in AWS settings, verify and save, restart server, confirm masked connection persists; run live scan and check coverage. Remove credentials and confirm that history remains but live scan requires a connection. Test an invalid key without overwriting an existing valid connection. Keep keys and database private.
