const express = require("express");
const detectionController = require("../controllers/detectionController");

const router = express.Router();

// Runs the attack detection engine against a supplied PKES packet and stores the result.
router.post("/", detectionController.detect);

module.exports = router;
