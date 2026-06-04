const { all } = require("../config/db");

async function getAnalytics() {
  const logs = await all("SELECT * FROM attack_logs ORDER BY id ASC");
  // Trend charts use the latest window while distribution metrics use the full log history.
  const latestLogs = logs.slice(-20);

  return {
    threat_score_trend: latestLogs.map(toTrendPoint("threat_score")),
    response_time_trend: latestLogs.map(toTrendPoint("response_time")),
    rssi_stability: latestLogs.map(toTrendPoint("rssi")),
    attack_distribution: groupCount(logs, "attack_type"),
    authentication_outcomes: groupCount(logs, "status"),
    detection_confidence_trend: latestLogs.map(toTrendPoint("confidence"))
  };
}

function toTrendPoint(key) {
  return (log) => ({
    timestamp: log.timestamp,
    session_id: log.session_id,
    value: log[key]
  });
}

function groupCount(logs, key) {
  // Convert raw log rows into the name/value shape expected by chart components.
  const counts = {};
  logs.forEach((log) => {
    counts[log[key]] = (counts[log[key]] || 0) + 1;
  });

  return Object.entries(counts).map(([name, value]) => ({ name, value }));
}

module.exports = {
  getAnalytics
};
