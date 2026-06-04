const logModel = require("../models/logModel");
const { successResponse } = require("../utils/helpers");

async function getSummary(req, res, next) {
  try {
    const counts = await logModel.getSummaryCounts();
    const latest = await logModel.getLatestLog();

    successResponse(res, {
      total_sessions: counts.total_sessions || 0,
      normal_authentications: counts.normal_authentications || 0,
      relay_attacks: counts.relay_attacks || 0,
      replay_attacks: counts.replay_attacks || 0,
      current_threat_score: latest?.threat_score || 0,
      detection_confidence: latest?.confidence || 0,
      system_status: "online"
    }, "Dashboard summary fetched");
  } catch (error) {
    next(error);
  }
}

async function getEvents(req, res, next) {
  try {
    const events = await logModel.getLatestLogs(10);
    successResponse(res, events, "Latest dashboard events fetched");
  } catch (error) {
    next(error);
  }
}

module.exports = {
  getSummary,
  getEvents
};
