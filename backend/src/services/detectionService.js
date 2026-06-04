const logModel = require("../models/logModel");
const { randomInt, nowIso } = require("../utils/helpers");

async function detectAttack(input) {
  const duplicatePacket = await logModel.packetIdExists(input.packet_id);
  const responseTime = Number(input.response_time);
  const failedAttempts = Number(input.failed_attempts || 0);
  const signalVariance = Number(input.signal_variance || 0);
  const rssi = Number(input.rssi);

  let result;

  // Reused packet IDs indicate a captured signal being replayed later.
  if (duplicatePacket) {
    result = {
      attack_type: "REPLAY",
      event_type: "Replay Attack Blocked",
      status: "BLOCKED",
      severity: "CRITICAL",
      threat_score: randomInt(75, 100),
      confidence: randomInt(90, 99)
    };
  } else if (responseTime >= 300) {
    // Relay attacks add measurable latency because signals are forwarded over distance.
    result = {
      attack_type: "RELAY",
      event_type: "Relay Attack Blocked",
      status: "BLOCKED",
      severity: "CRITICAL",
      threat_score: randomInt(75, 100),
      confidence: randomInt(90, 99)
    };
  } else if (rssi < -80 || signalVariance > 0.5 || failedAttempts > 1) {
    // Weak RSSI, unstable signal behavior, or repeated failures are treated as suspicious.
    result = {
      attack_type: "NONE",
      event_type: "Signal Variance Warning",
      status: "FLAGGED",
      severity: "WARNING",
      threat_score: randomInt(35, 60),
      confidence: randomInt(75, 90)
    };
  } else {
    result = {
      attack_type: "NORMAL",
      event_type: "Authentication Granted",
      status: "GRANTED",
      severity: "INFO",
      threat_score: randomInt(5, 25),
      confidence: randomInt(85, 96)
    };
  }

  // Persist the normalized telemetry alongside the detection result for analytics.
  const log = {
    timestamp: nowIso(),
    session_id: input.session_id,
    packet_id: input.packet_id,
    response_time: responseTime,
    packet_interval: Number(input.packet_interval),
    rssi,
    failed_attempts: failedAttempts,
    signal_variance: signalVariance,
    ...result
  };

  return {
    detection: result,
    log
  };
}

async function detectAndSave(input) {
  const { detection, log } = await detectAttack(input);
  // Saving every detection keeps dashboard, analytics, and event logs in sync.
  const savedLog = await logModel.createLog(log);
  return {
    ...detection,
    log: savedLog
  };
}

module.exports = {
  detectAttack,
  detectAndSave
};
