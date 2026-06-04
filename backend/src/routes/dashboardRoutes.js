const express = require("express");
const dashboardController = require("../controllers/dashboardController");

const router = express.Router();

// Dashboard routes expose aggregated security metrics and the latest detection events.
router.get("/summary", dashboardController.getSummary);
router.get("/events", dashboardController.getEvents);

module.exports = router;
