const express = require("express");
const simulationController = require("../controllers/simulationController");

const router = express.Router();

// Simulation routes support both packet-level demos and shared dashboard state updates.
router.post("/normal", simulationController.runNormal);
router.post("/relay", simulationController.runRelay);
router.post("/replay", simulationController.runReplay);
// /run mutates the synchronized simulation state consumed by Dashboard/Monitoring.
router.post("/run", simulationController.runInteractive);
router.get("/state", simulationController.getState);
router.get("/logs", simulationController.getLogs);
router.post("/reset", simulationController.reset);

module.exports = router;
