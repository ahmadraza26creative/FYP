const detectionService = require("../services/detectionService");
const { errorResponse, successResponse } = require("../utils/helpers");

async function detect(req, res, next) {
  try {
    // Require the full packet telemetry set so threat scoring cannot run on partial data.
    const required = ["session_id", "packet_id", "response_time", "packet_interval", "rssi", "failed_attempts", "signal_variance"];
    const missing = required.filter((field) => req.body[field] === undefined || req.body[field] === null);

    if (missing.length) {
      return errorResponse(res, 400, `Missing required fields: ${missing.join(", ")}`);
    }

    const result = await detectionService.detectAndSave(req.body);
    return successResponse(res, result, "Detection completed and log saved");
  } catch (error) {
    next(error);
  }
}

module.exports = {
  detect
};
