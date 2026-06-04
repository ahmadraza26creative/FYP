const express = require("express");
const logsController = require("../controllers/logsController");

const router = express.Router();

// Log route supports filtered retrieval for investigation and event history views.
router.get("/", logsController.getLogs);

module.exports = router;
