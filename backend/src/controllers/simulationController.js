const simulationService = require("../services/simulationService");
const { successResponse } = require("../utils/helpers");

async function runNormal(req, res, next) {
  try {
    const data = await simulationService.runSimulation("normal");
    successResponse(res, data, "Normal authentication simulation completed");
  } catch (error) {
    next(error);
  }
}

async function runRelay(req, res, next) {
  try {
    const data = await simulationService.runSimulation("relay");
    successResponse(res, data, "Relay attack simulation completed");
  } catch (error) {
    next(error);
  }
}

async function runReplay(req, res, next) {
  try {
    const data = await simulationService.runSimulation("replay");
    successResponse(res, data, "Replay attack simulation completed");
  } catch (error) {
    next(error);
  }
}

async function runInteractive(req, res, next) {
  try {
    // This endpoint updates the shared simulation state used by Dashboard and Monitoring.
    const data = await simulationService.runInteractiveSimulation(req.body || {});
    successResponse(res, data, "Interactive simulation completed");
  } catch (error) {
    next(error);
  }
}

async function getState(req, res, next) {
  try {
    const data = await simulationService.getInteractiveState();
    successResponse(res, data, "Simulation state fetched");
  } catch (error) {
    next(error);
  }
}

async function getLogs(req, res, next) {
  try {
    const logs = await simulationService.getDemoLogs(req.query.limit || 25);
    successResponse(res, logs, "Simulation logs fetched");
  } catch (error) {
    next(error);
  }
}

async function reset(req, res, next) {
  try {
    // Reset clears the synchronized demo state so all frontend views return to safe defaults.
    const data = await simulationService.resetInteractiveSimulation();
    successResponse(res, data, "Simulation state reset");
  } catch (error) {
    next(error);
  }
}

module.exports = {
  runNormal,
  runRelay,
  runReplay,
  runInteractive,
  getState,
  getLogs,
  reset
};
