const logModel = require("../models/logModel");
const { successResponse } = require("../utils/helpers");

async function getLogs(req, res, next) {
  try {
    const logs = await logModel.getLogs(req.query);
    successResponse(res, logs, "Logs fetched");
  } catch (error) {
    next(error);
  }
}

module.exports = {
  getLogs
};
