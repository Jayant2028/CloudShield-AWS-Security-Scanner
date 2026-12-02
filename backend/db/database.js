import { DatabaseSync } from 'node:sqlite';
import { DB_PATH } from '../config/settings.js';
let db;
export function database(){
 if(db)return db;
 db=new DatabaseSync(DB_PATH);
 db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
 CREATE TABLE IF NOT EXISTS aws_credentials(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, encrypted TEXT NOT NULL, region TEXT NOT NULL, account TEXT NOT NULL, key_suffix TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, duration_s REAL, result TEXT, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE);`);
 if(!db.prepare('PRAGMA table_info(scans)').all().some(c=>c.name==='user_id'))db.exec('ALTER TABLE scans ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE');
 db.exec('CREATE INDEX IF NOT EXISTS scans_owner ON scans(user_id,id)');
 return db;
}
