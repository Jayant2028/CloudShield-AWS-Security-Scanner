export const DB_PATH = process.env.SCANNER_DB || "scan_history.db";
export const REPORT_DIR = process.env.SCANNER_REPORTS || "reports";
export const DEFAULT_REGION = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "ap-south-1";
