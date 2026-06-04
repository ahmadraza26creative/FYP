const express = require("express");
const analyticsController = require("../controllers/analyticsController");

const router = express.Router();

// Analytics route returns chart-ready trends derived from persisted attack logs.
router.get("/", analyticsController.getAnalytics);

module.exports = router;
