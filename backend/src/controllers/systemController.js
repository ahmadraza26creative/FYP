const { successResponse } = require("../utils/helpers");

function getSystemStatus(req, res) {
  successResponse(res, {
    key_fob_esp32: "online",
    vehicle_esp32: "online",
    backend_api: "online",
    detection_engine: "active",
    database: "online",
    alert_system: "ready"
  }, "System status fetched");
}

module.exports = {
  getSystemStatus
};
