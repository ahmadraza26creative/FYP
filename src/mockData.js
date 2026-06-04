export const scenarios = {
  baseline: {
    id: "baseline",
    name: "Baseline Authentication",
    classification: "Normal Authentication",
    attackType: "None",
    status: "GRANTED",
    severity: "INFO",
    responseTime: 42,
    relayDelay: 18,
    rssi: -47,
    packetInterval: 180,
    threatScore: 14,
    confidence: 88,
    sessionId: "SES-2026-001",
    packetId: "PKT-48291",
    alertOutput: "Access granted inside calibrated authentication window.",
    helper: "Clean challenge-response exchange between simulated key fob and receiver."
  },
  relay: {
    id: "relay",
    name: "Relay Delay Injection",
    classification: "Relay Attack",
    attackType: "Relay",
    status: "BLOCKED",
    severity: "CRITICAL",
    responseTime: 684,
    relayDelay: 621,
    rssi: -78,
    packetInterval: 430,
    threatScore: 93,
    confidence: 97,
    sessionId: "SES-2026-002",
    packetId: "PKT-48304",
    alertOutput: "Authentication blocked because round-trip latency exceeds PKES distance threshold.",
    helper: "Injected delay simulates extended communication distance between key fob and vehicle."
  },
  replay: {
    id: "replay",
    name: "Replay Packet Injection",
    classification: "Replay Attack",
    attackType: "Replay",
    status: "BLOCKED",
    severity: "CRITICAL",
    responseTime: 76,
    relayDelay: 24,
    rssi: -52,
    packetInterval: 112,
    threatScore: 86,
    confidence: 95,
    sessionId: "SES-2026-003",
    packetId: "PKT-48291",
    alertOutput: "Authentication blocked after duplicate packet signature was detected.",
    helper: "Repeated packet ID appears inside the authentication window."
  }
};

export const eventLog = [
  {
    timestamp: "2026-06-02 10:31:22",
    sessionId: "SES-2026-001",
    packetId: "PKT-48291",
    event: "Challenge-response verified",
    attackType: "None",
    responseTime: 42,
    rssi: -47,
    threatScore: 14,
    severity: "INFO",
    status: "GRANTED"
  },
  {
    timestamp: "2026-06-02 10:32:10",
    sessionId: "SES-2026-002",
    packetId: "PKT-48304",
    event: "Relay delay threshold exceeded",
    attackType: "Relay",
    responseTime: 684,
    rssi: -78,
    threatScore: 93,
    severity: "CRITICAL",
    status: "BLOCKED"
  },
  {
    timestamp: "2026-06-02 10:33:05",
    sessionId: "SES-2026-003",
    packetId: "PKT-48291",
    event: "Duplicate packet signature",
    attackType: "Replay",
    responseTime: 76,
    rssi: -52,
    threatScore: 86,
    severity: "CRITICAL",
    status: "BLOCKED"
  },
  {
    timestamp: "2026-06-02 10:34:18",
    sessionId: "SES-2026-004",
    packetId: "PKT-48317",
    event: "RSSI variance outside baseline",
    attackType: "Unknown",
    responseTime: 118,
    rssi: -84,
    threatScore: 61,
    severity: "WARNING",
    status: "FLAGGED"
  },
  {
    timestamp: "2026-06-02 10:35:44",
    sessionId: "SES-2026-005",
    packetId: "PKT-48320",
    event: "Authentication window completed",
    attackType: "None",
    responseTime: 36,
    rssi: -43,
    threatScore: 11,
    severity: "INFO",
    status: "GRANTED"
  },
  {
    timestamp: "2026-06-02 10:36:19",
    sessionId: "SES-2026-006",
    packetId: "PKT-48328",
    event: "Packet interval drift detected",
    attackType: "Relay",
    responseTime: 392,
    rssi: -69,
    threatScore: 78,
    severity: "CRITICAL",
    status: "BLOCKED"
  }
];

export const telemetryTimeline = [
  { time: "10:31", threat: 14, latency: 42, rssi: -47, confidence: 88 },
  { time: "10:32", threat: 93, latency: 684, rssi: -78, confidence: 97 },
  { time: "10:33", threat: 86, latency: 76, rssi: -52, confidence: 95 },
  { time: "10:34", threat: 61, latency: 118, rssi: -84, confidence: 81 },
  { time: "10:35", threat: 11, latency: 36, rssi: -43, confidence: 90 },
  { time: "10:36", threat: 78, latency: 392, rssi: -69, confidence: 92 },
  { time: "10:37", threat: 18, latency: 55, rssi: -49, confidence: 87 }
];

export const authVolume = [
  { time: "08:00", sessions: 18 },
  { time: "09:00", sessions: 31 },
  { time: "10:00", sessions: 46 },
  { time: "11:00", sessions: 39 },
  { time: "12:00", sessions: 24 },
  { time: "13:00", sessions: 35 },
  { time: "14:00", sessions: 43 }
];

export const packetTimelineEvents = [
  { time: "08:15", title: "Session Started", detail: "SES-2026-001", type: "INFO" },
  { time: "08:16", title: "Session Completed", detail: "Authentication granted", type: "INFO" },
  { time: "09:42", title: "Relay Attack", detail: "684 ms response latency", type: "CRITICAL" },
  { time: "10:08", title: "Alert Generated", detail: "Vehicle receiver blocked access", type: "CRITICAL" },
  { time: "11:27", title: "Replay Attack", detail: "Packet PKT-48291 repeated", type: "CRITICAL" },
  { time: "12:40", title: "Signal Variance Warning", detail: "RSSI drift reached -84 dBm", type: "WARNING" }
];

export const integrityIndicators = [
  { label: "RSSI Stability", value: 82, tone: "good" },
  { label: "Packet Consistency", value: 91, tone: "good" },
  { label: "Signal Variance", value: 34, tone: "warning" },
  { label: "Communication Health", value: 88, tone: "good" }
];

export const moduleChain = [
  { name: "Key Fob ESP32", role: "Key Fob Signal", status: "ONLINE" },
  { name: "Vehicle ESP32", role: "Vehicle Receiver", status: "ONLINE" },
  { name: "Flask Analyzer", role: "Packet Analyzer", status: "STAGED" },
  { name: "ML Classifier", role: "Detection Engine", status: "ONLINE" },
  { name: "Alert Output", role: "Threat Classification", status: "ARMED" }
];

export const hardwareStatus = [
  { name: "ESP32 Key Fob Unit", group: "Hardware Link Status", status: "ONLINE", detail: "RSSI baseline -45 dBm" },
  { name: "ESP32 Vehicle Unit", group: "Hardware Link Status", status: "ONLINE", detail: "Receiver window 500 ms" },
  { name: "Flask Backend", group: "Software Module", status: "STAGED", detail: "API integration pending" },
  { name: "ML Detection Engine", group: "Software Module", status: "ONLINE", detail: "Mock classifier active" },
  { name: "Database Logging", group: "Storage", status: "STAGED", detail: "Frontend log buffer" },
  { name: "Alert System", group: "Response", status: "ONLINE", detail: "Block/flag decisions enabled" }
];

export const attackDistribution = [
  { name: "Normal", value: 42, color: "#3A7D44" },
  { name: "Relay", value: 19, color: "#B42318" },
  { name: "Replay", value: 13, color: "#B7791F" },
  { name: "Warning", value: 8, color: "#B7791F" }
];

export const outcomeRatio = [
  { name: "GRANTED", value: 46, color: "#3A7D44" },
  { name: "BLOCKED", value: 27, color: "#B42318" },
  { name: "FLAGGED", value: 9, color: "#B7791F" }
];
