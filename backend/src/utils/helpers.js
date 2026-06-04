function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomFloat(min, max, decimals = 2) {
  return Number((Math.random() * (max - min) + min).toFixed(decimals));
}

function buildSessionId() {
  return `SES-2026-${randomInt(1, 999).toString().padStart(3, "0")}`;
}

function buildPacketId() {
  return `PKT-${randomInt(48000, 49999)}`;
}

function nowIso() {
  return new Date().toISOString();
}

function successResponse(res, data, message = "Request completed successfully") {
  // Standard response envelope keeps frontend fetch handling consistent across endpoints.
  return res.json({ success: true, data, message });
}

function errorResponse(res, statusCode, error) {
  return res.status(statusCode).json({ success: false, error });
}

module.exports = {
  randomInt,
  randomFloat,
  buildSessionId,
  buildPacketId,
  nowIso,
  successResponse,
  errorResponse
};
