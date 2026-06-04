require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { initializeDatabase } = require("./src/config/db");

const dashboardRoutes = require("./src/routes/dashboardRoutes");
const simulationRoutes = require("./src/routes/simulationRoutes");
const logsRoutes = require("./src/routes/logsRoutes");
const analyticsRoutes = require("./src/routes/analyticsRoutes");
const systemRoutes = require("./src/routes/systemRoutes");
const detectionRoutes = require("./src/routes/detectionRoutes");
const authRoutes = require("./src/routes/authRoutes");
const { protect } = require("./src/middleware/authMiddleware");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors({
  origin: [process.env.CLIENT_ORIGIN || "http://localhost:5173", "http://localhost:5174"],
  credentials: true
}));
app.use(express.json());

// Public liveness check used by the frontend/dev tooling before calling protected APIs.
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    data: {
      status: "online",
      service: "PKES Attack Detection Backend",
      version: "1.0.0"
    },
    message: "Backend service is running"
  });
});

// Auth routes stay public; all product data APIs require a verified JWT.
app.use("/api/auth", authRoutes);
app.use("/api/dashboard", protect, dashboardRoutes);
app.use("/api/simulation", protect, simulationRoutes);
app.use("/api/logs", protect, logsRoutes);
app.use("/api/analytics", protect, analyticsRoutes);
app.use("/api/system", protect, systemRoutes);
app.use("/api/detect", protect, detectionRoutes);

// Keep unknown API paths JSON-only so frontend callers receive predictable errors.
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: "API route not found"
  });
});

// Final error boundary for async controllers that delegate with next(error).
app.use((error, req, res, next) => {
  console.error(error);
  res.status(500).json({
    success: false,
    error: "Internal server error"
  });
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`PKES backend running on http://localhost:${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Failed to initialize database:", error);
    process.exit(1);
  });
