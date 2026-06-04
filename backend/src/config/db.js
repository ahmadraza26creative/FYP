const fs = require("fs");
const path = require("path");
const sqlite3 = require("sqlite3").verbose();
const { buildPacketId, buildSessionId, nowIso } = require("../utils/helpers");

const dbRelativePath = process.env.DB_PATH || "src/database/pkes_logs.db";
const dbPath = path.join(__dirname, "..", "..", dbRelativePath);
const dbDir = path.dirname(dbPath);

// Ensure the SQLite directory exists before opening the database file.
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

const db = new sqlite3.Database(dbPath);

// Promise wrappers keep sqlite3 callback APIs usable with async/await controllers.
function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function onRun(error) {
      if (error) reject(error);
      else resolve({ id: this.lastID, changes: this.changes });
    });
  });
}

function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (error, row) => {
      if (error) reject(error);
      else resolve(row);
    });
  });
}

function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (error, rows) => {
      if (error) reject(error);
      else resolve(rows);
    });
  });
}

async function initializeDatabase() {
  // Users store bcrypt password hashes only; public user queries intentionally omit this field.
  await run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await run("DROP TRIGGER IF EXISTS set_users_updated_at");

  // SQLite does not auto-update timestamp columns, so a trigger maintains updated_at.
  await run(`
    CREATE TRIGGER IF NOT EXISTS set_users_updated_at
    AFTER UPDATE ON users
    FOR EACH ROW
    WHEN NEW.updated_at = OLD.updated_at
    BEGIN
      UPDATE users SET updated_at = CURRENT_TIMESTAMP WHERE id = OLD.id;
    END
  `);

  await run(`
    -- Detection logs are the source for dashboard summaries, analytics, and event history.
    CREATE TABLE IF NOT EXISTS attack_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      session_id TEXT NOT NULL,
      packet_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      attack_type TEXT NOT NULL,
      response_time INTEGER NOT NULL,
      packet_interval INTEGER NOT NULL,
      rssi INTEGER NOT NULL,
      failed_attempts INTEGER NOT NULL,
      signal_variance REAL NOT NULL,
      threat_score INTEGER NOT NULL,
      confidence INTEGER NOT NULL,
      status TEXT NOT NULL,
      severity TEXT NOT NULL
    )
  `);

  await run(`
    -- Simulation logs preserve the user-facing scenario outcomes shown in live feeds.
    CREATE TABLE IF NOT EXISTS simulation_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      event_type TEXT NOT NULL,
      simulation_mode TEXT NOT NULL,
      attack_type TEXT,
      protection_enabled INTEGER NOT NULL,
      result TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      message TEXT NOT NULL
    )
  `);

  await run(`
    -- A single-row state table keeps Dashboard, Monitoring, and Simulation synchronized.
    CREATE TABLE IF NOT EXISTS simulation_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      data_json TEXT NOT NULL,
      metrics_json TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  const countRow = await get("SELECT COUNT(*) AS count FROM attack_logs");
  if (countRow.count === 0) {
    // Seed realistic baseline telemetry so dashboards are useful before the first simulation.
    await seedDatabase();
  }

  await run("UPDATE attack_logs SET event_type = 'Relay Attack Blocked' WHERE event_type = 'Relay Attack Detected'");
  await run("UPDATE attack_logs SET event_type = 'Replay Attack Blocked' WHERE event_type = 'Replay Attack Detected'");
}

async function seedDatabase() {
  const seedRows = [
    ["Authentication Granted", "NORMAL", 42, 180, -47, 0, 0.12, 14, 88, "GRANTED", "INFO"],
    ["Relay Attack Blocked", "RELAY", 684, 430, -78, 2, 0.44, 93, 97, "BLOCKED", "CRITICAL"],
    ["Replay Attack Blocked", "REPLAY", 76, 112, -52, 1, 0.18, 86, 95, "BLOCKED", "CRITICAL"],
    ["Signal Variance Warning", "NONE", 118, 390, -84, 2, 0.62, 58, 82, "FLAGGED", "WARNING"],
    ["Authentication Granted", "NORMAL", 36, 210, -43, 0, 0.09, 11, 90, "GRANTED", "INFO"],
    ["Relay Attack Blocked", "RELAY", 392, 470, -69, 2, 0.38, 78, 92, "BLOCKED", "CRITICAL"],
    ["Authentication Granted", "NORMAL", 55, 250, -49, 0, 0.15, 18, 87, "GRANTED", "INFO"]
  ];

  for (const row of seedRows) {
    await run(
      `INSERT INTO attack_logs (
        timestamp, session_id, packet_id, event_type, attack_type, response_time,
        packet_interval, rssi, failed_attempts, signal_variance, threat_score,
        confidence, status, severity
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [nowIso(), buildSessionId(), buildPacketId(), ...row]
    );
  }
}

module.exports = {
  db,
  run,
  get,
  all,
  initializeDatabase
};
