const analyticsService = require("../services/analyticsService");
const { successResponse } = require("../utils/helpers");

async function getAnalytics(req, res, next) {
  try {
    const analytics = await analyticsService.getAnalytics();
    successResponse(res, analytics, "Analytics data fetched");
  } catch (error) {
    next(error);
  }
}

module.exports = {
  getAnalytics
};
