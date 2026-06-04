const express = require("express");
const systemController = require("../controllers/systemController");

const router = express.Router();

// System status route reports the simulated health of PKES hardware and services.
router.get("/status", systemController.getSystemStatus);

module.exports = router;
