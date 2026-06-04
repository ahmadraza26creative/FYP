const detectionService = require("./detectionService");
const logModel = require("../models/logModel");
const { run, get, all } = require("../config/db");
const { buildPacketId, buildSessionId, randomFloat, randomInt } = require("../utils/helpers");

const defaultData = {
  vehicleStatus: "Locked",
  accessStatus: "Safe",
  currentEventType: "Idle",
  attackType: "None",
  riskScore: 8,
  lastActivity: "No simulation has been run yet.",
  securityStatus: "Safe",
  keyFobDistance: "Nearby",
  capturedSignal: "None",
  affectedRecord: ""
};

const defaultMetrics = {
  totalSimulations: 0,
  normalEvents: 0,
  relayAttacks: 0,
  replayAttacks: 0,
  attacksSuccessful: 0,
  attacksBlocked: 0,
  currentRiskScore: 8,
  protectionStatus: "Ready"
};

const severityRisk = {
  Low: 18,
  Medium: 34,
  High: 58,
  Critical: 82
};

// Normal packets model nearby key fob communication with low latency and stable signal quality.
function generateNormalPacket() {
  return {
    session_id: buildSessionId(),
    packet_id: buildPacketId(),
    response_time: randomInt(15, 120),
    packet_interval: randomInt(100, 300),
    rssi: randomInt(-60, -35),
    failed_attempts: randomInt(0, 1),
    signal_variance: randomFloat(0.04, 0.3)
  };
}

// Relay packets intentionally introduce distance-like delay, weaker RSSI, and more variance.
function generateRelayPacket() {
  return {
    session_id: buildSessionId(),
    packet_id: buildPacketId(),
    response_time: randomInt(300, 900),
    packet_interval: randomInt(320, 500),
    rssi: randomInt(-85, -60),
    failed_attempts: randomInt(1, 3),
    signal_variance: randomFloat(0.25, 0.55)
  };
}

async function generateReplayPacket() {
  const packet = generateNormalPacket();
  const latestLogs = await logModel.getLatestLogs(1);
  // Reusing a previous packet ID lets the detection engine classify the signal as replayed.
  packet.packet_id = latestLogs[0]?.packet_id || "PKT-48291";
  packet.response_time = randomInt(35, 110);
  packet.packet_interval = randomInt(100, 180);
  packet.rssi = randomInt(-62, -40);
  packet.signal_variance = randomFloat(0.08, 0.25);
  return packet;
}

async function runSimulation(type) {
  let packet;

  if (type === "relay") {
    packet = generateRelayPacket();
  } else if (type === "replay") {
    packet = await generateReplayPacket();
  } else {
    packet = generateNormalPacket();
  }

  const result = await detectionService.detectAndSave(packet);
  return {
    packet,
    result
  };
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

async function ensureDemoState() {
  const existing = await get("SELECT * FROM simulation_state WHERE id = 1");
  if (existing) {
    // Merge stored JSON over defaults so new fields get safe values after schema changes.
    return {
      data: { ...defaultData, ...JSON.parse(existing.data_json) },
      metrics: { ...defaultMetrics, ...JSON.parse(existing.metrics_json) }
    };
  }

  await run(
    "INSERT INTO simulation_state (id, data_json, metrics_json) VALUES (1, ?, ?)",
    [JSON.stringify(defaultData), JSON.stringify(defaultMetrics)]
  );

  return {
    data: clone(defaultData),
    metrics: clone(defaultMetrics)
  };
}

async function saveDemoState(data, metrics) {
  await run(
    "UPDATE simulation_state SET data_json = ?, metrics_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1",
    [JSON.stringify(data), JSON.stringify(metrics)]
  );
}

function buildFlow(mode, resultType) {
  // The flow feeds the frontend step timeline with mode-specific labels and statuses.
  if (mode === "relay") {
    return [
      { label: "Vehicle sends challenge", status: "complete" },
      { label: "Relay device 1 captures signal", status: "warning" },
      { label: "Relay device 2 forwards to key fob", status: "warning" },
      { label: resultType === "blocked" ? "Suspicious timing blocked" : "Relayed response accepted", status: resultType },
      { label: resultType === "blocked" ? "Vehicle remains locked" : "Vehicle unlocks maliciously", status: resultType }
    ];
  }

  if (mode === "replay") {
    return [
      { label: "Previous key fob signal captured", status: "warning" },
      { label: "Old response stored", status: "warning" },
      { label: "Attacker replays signal", status: "warning" },
      { label: resultType === "blocked" ? "Replay detected" : "Old signal accepted", status: resultType },
      { label: resultType === "blocked" ? "Vehicle remains locked" : "Vehicle unlocks maliciously", status: resultType }
    ];
  }

  return [
    { label: "Vehicle sends challenge", status: "complete" },
    { label: "Key fob receives signal", status: "complete" },
    { label: "Key fob responds", status: "complete" },
    { label: "Response verified", status: "normal" },
    { label: "Legitimate access granted", status: "normal" }
  ];
}

function latestResultFromLog(log) {
  if (!log) return null;

  // Rehydrate the latest simulation result from the persisted log for page refreshes.
  const resultType =
    log.result === "Normal Activity"
      ? "normal"
      : log.result === "Attack Blocked"
        ? "blocked"
        : "successful";

  return {
    eventType: log.eventType,
    result: log.result,
    riskLevel: log.riskLevel,
    message: log.message,
    resultType,
    mode: log.simulationMode,
    flow: buildFlow(log.simulationMode, resultType),
    attackType: log.attackType,
    protectionEnabled: Boolean(log.protectionEnabled)
  };
}

function formatTimestamp(date = new Date()) {
  return date.toISOString();
}

async function addDemoLog({ eventType, simulationMode, attackType, protectionEnabled, result, riskLevel, message }) {
  await run(
    `INSERT INTO simulation_logs (
      timestamp, event_type, simulation_mode, attack_type, protection_enabled, result, risk_level, message
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [formatTimestamp(), eventType, simulationMode, attackType || null, protectionEnabled ? 1 : 0, result, riskLevel, message]
  );
}

async function getDemoLogs(limit = 25) {
  return all(
    `SELECT
      id,
      timestamp,
      event_type AS eventType,
      simulation_mode AS simulationMode,
      attack_type AS attackType,
      protection_enabled AS protectionEnabled,
      result,
      risk_level AS riskLevel,
      message
    FROM simulation_logs
    ORDER BY id DESC
    LIMIT ?`,
    [Number(limit)]
  );
}

function normalizeRunOptions(options = {}) {
  const mode = options.mode || "normal";
  const protectionEnabled = Boolean(options.protectionEnabled);
  const attackType = mode === "relay" ? "Relay Attack" : mode === "replay" ? "Replay Attack" : "None";
  const severity = options.severity || "Medium";

  return {
    mode,
    protectionEnabled,
    attackType,
    severity
  };
}

async function runInteractiveSimulation(options) {
  const normalized = normalizeRunOptions(options);
  const current = await ensureDemoState();
  const data = clone(current.data);
  const metrics = clone(current.metrics);
  const isRelay = normalized.mode === "relay";
  const isReplay = normalized.mode === "replay";
  const isAttack = isRelay || isReplay;
  const isBlocked = isAttack && normalized.protectionEnabled;
  const riskDelta = severityRisk[normalized.severity] || severityRisk.Medium;

  metrics.totalSimulations += 1;

  let resultType = "normal";
  let eventType = "Normal Activity";
  let result = "Normal Activity";
  let riskLevel = "Low";
  let message = "Normal Event: Vehicle and key fob communicated legitimately.";
  let affectedRecord = "lastActivity";

  if (!isAttack) {
    // Normal communication keeps risk low and grants legitimate access without raising attack counts.
    metrics.normalEvents += 1;
    metrics.currentRiskScore = Math.max(6, Math.min(18, data.riskScore + randomInt(-2, 2)));
    metrics.protectionStatus = normalized.protectionEnabled ? "ON" : "OFF";

    data.vehicleStatus = "Unlocked";
    data.accessStatus = "Safe";
    data.currentEventType = "Normal Legitimate Communication";
    data.attackType = "None";
    data.securityStatus = "Safe";
    data.keyFobDistance = "Nearby";
    data.capturedSignal = "None";
    data.riskScore = metrics.currentRiskScore;
    data.lastActivity = message;
    data.affectedRecord = affectedRecord;
  } else if (isBlocked) {
    // Protection ON blocks relay/replay attempts while still increasing controlled risk telemetry.
    resultType = "blocked";
    eventType = `${normalized.attackType} Blocked`;
    result = "Attack Blocked";
    riskLevel = normalized.severity;
    message = isRelay
      ? "Relay Attack Blocked: Suspicious distance/timing behavior detected."
      : "Replay Attack Blocked: Old/stale signal rejected.";
    affectedRecord = "securityStatus";

    if (isRelay) metrics.relayAttacks += 1;
    if (isReplay) metrics.replayAttacks += 1;
    metrics.attacksBlocked += 1;
    metrics.currentRiskScore = Math.min(36, data.riskScore + Math.round(riskDelta / 8));
    metrics.protectionStatus = "ON";

    data.vehicleStatus = "Locked";
    data.accessStatus = "Blocked";
    data.currentEventType = normalized.mode === "relay" ? "Relay Attack" : "Replay Attack";
    data.attackType = normalized.attackType;
    data.securityStatus = "Safe";
    data.keyFobDistance = isRelay ? "Far Away" : "Previously Nearby";
    data.capturedSignal = isReplay ? "Rejected old response" : "None";
    data.riskScore = metrics.currentRiskScore;
    data.lastActivity = message;
    data.affectedRecord = affectedRecord;
  } else {
    // Protection OFF allows the simulated attack to succeed and pushes dashboard risk upward.
    resultType = "successful";
    eventType = `${normalized.attackType} Successful`;
    result = "Malicious Access Granted";
    riskLevel = normalized.severity;
    message = isRelay
      ? "Relay Attack Successful: Vehicle accepted relayed key fob response."
      : "Replay Attack Successful: Vehicle accepted an old captured signal.";

    if (isRelay) metrics.relayAttacks += 1;
    if (isReplay) metrics.replayAttacks += 1;
    metrics.attacksSuccessful += 1;
    metrics.currentRiskScore = Math.min(100, Math.max(data.riskScore, riskDelta + randomInt(8, 18)));
    metrics.protectionStatus = "OFF";

    data.vehicleStatus = "Unlocked";
    data.accessStatus = "Compromised";
    data.currentEventType = normalized.mode === "relay" ? "Relay Attack" : "Replay Attack";
    data.attackType = normalized.attackType;
    data.securityStatus = "At Risk";
    data.keyFobDistance = isRelay ? "Far Away" : "Previously Nearby";
    data.capturedSignal = isReplay ? "Stored old response accepted" : "None";
    data.riskScore = metrics.currentRiskScore;
    data.lastActivity = message;
    data.affectedRecord = "accessStatus";
  }

  // Save both aggregate state and append-only logs so all frontend pages share one truth.
  await saveDemoState(data, metrics);
  await addDemoLog({
    eventType,
    simulationMode: normalized.mode,
    attackType: isAttack ? normalized.attackType : null,
    protectionEnabled: normalized.protectionEnabled,
    result,
    riskLevel,
    message
  });

  return {
    data,
    metrics,
    latestResult: {
      eventType,
      result,
      riskLevel,
      message,
      resultType,
      mode: normalized.mode,
      flow: buildFlow(normalized.mode, resultType),
      attackType: isAttack ? normalized.attackType : null,
      protectionEnabled: normalized.protectionEnabled
    },
    logs: await getDemoLogs()
  };
}

async function getInteractiveState() {
  const state = await ensureDemoState();
  const logs = await getDemoLogs();
  return {
    ...state,
    logs,
    latestResult: latestResultFromLog(logs[0])
  };
}

async function resetInteractiveSimulation() {
  await run("DELETE FROM simulation_logs");
  await saveDemoState(clone(defaultData), clone(defaultMetrics));
  return {
    data: clone(defaultData),
    metrics: clone(defaultMetrics),
    latestResult: null,
    logs: []
  };
}

module.exports = {
  generateNormalPacket,
  generateRelayPacket,
  generateReplayPacket,
  runSimulation,
  runInteractiveSimulation,
  getInteractiveState,
  getDemoLogs,
  resetInteractiveSimulation
};
