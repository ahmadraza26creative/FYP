const { run, get, all } = require("../config/db");

async function createLog(log) {
  const result = await run(
    `INSERT INTO attack_logs (
      timestamp, session_id, packet_id, event_type, attack_type, response_time,
      packet_interval, rssi, failed_attempts, signal_variance, threat_score,
      confidence, status, severity
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      log.timestamp,
      log.session_id,
      log.packet_id,
      log.event_type,
      log.attack_type,
      log.response_time,
      log.packet_interval,
      log.rssi,
      log.failed_attempts,
      log.signal_variance,
      log.threat_score,
      log.confidence,
      log.status,
      log.severity
    ]
  );

  return getLogById(result.id);
}

async function getLogById(id) {
  return get("SELECT * FROM attack_logs WHERE id = ?", [id]);
}

async function getLatestLogs(limit = 10) {
  return all("SELECT * FROM attack_logs ORDER BY id DESC LIMIT ?", [Number(limit)]);
}

async function getLogs(filters = {}) {
  const where = [];
  const params = [];

  // Build parameterized filters to keep log search flexible without string-interpolating input.
  if (filters.attack_type) {
    where.push("attack_type = ?");
    params.push(filters.attack_type.toUpperCase());
  }
  if (filters.severity) {
    where.push("severity = ?");
    params.push(filters.severity.toUpperCase());
  }
  if (filters.status) {
    where.push("status = ?");
    params.push(filters.status.toUpperCase());
  }

  const limit = Math.min(Number(filters.limit) || 100, 500);
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
  params.push(limit);

  return all(`SELECT * FROM attack_logs ${whereSql} ORDER BY id DESC LIMIT ?`, params);
}

async function packetIdExists(packetId) {
  // Packet reuse is a replay-attack signal in the detection service.
  const row = await get("SELECT id FROM attack_logs WHERE packet_id = ? LIMIT 1", [packetId]);
  return Boolean(row);
}

async function getSummaryCounts() {
  return get(`
    SELECT
      COUNT(*) AS total_sessions,
      SUM(CASE WHEN attack_type = 'NORMAL' THEN 1 ELSE 0 END) AS normal_authentications,
      SUM(CASE WHEN attack_type = 'RELAY' THEN 1 ELSE 0 END) AS relay_attacks,
      SUM(CASE WHEN attack_type = 'REPLAY' THEN 1 ELSE 0 END) AS replay_attacks
    FROM attack_logs
  `);
}

async function getLatestLog() {
  return get("SELECT * FROM attack_logs ORDER BY id DESC LIMIT 1");
}

module.exports = {
  createLog,
  getLogById,
  getLatestLogs,
  getLogs,
  packetIdExists,
  getSummaryCounts,
  getLatestLog
};
