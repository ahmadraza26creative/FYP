const express = require("express");
const authController = require("../controllers/authController");
const { protect } = require("../middleware/authMiddleware");

const router = express.Router();

// Authentication routes for account creation, login, and current-session lookup.
router.post("/register", authController.register);
router.post("/login", authController.login);
router.get("/me", protect, authController.me);
// JWT logout is stateless; the client clears its stored token after this response.
router.post("/logout", authController.logout);

module.exports = router;
