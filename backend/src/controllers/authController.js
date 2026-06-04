const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const userModel = require("../models/userModel");
const { errorResponse, successResponse } = require("../utils/helpers");

const passwordMinLength = 8;

function getJwtConfig() {
  return {
    secret: process.env.JWT_SECRET,
    expiresIn: process.env.JWT_EXPIRES_IN || "1d"
  };
}

function signToken(user) {
  const { secret, expiresIn } = getJwtConfig();
  // Keep the JWT payload minimal; user profile details are fetched through /me.
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    secret,
    { expiresIn }
  );
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function validateRegisterInput({ name, email, password }) {
  if (!name || !String(name).trim()) return "Name is required.";
  if (!email || !String(email).trim()) return "Email is required.";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizeEmail(email))) return "A valid email is required.";
  if (!password) return "Password is required.";
  if (String(password).length < passwordMinLength) return `Password must be at least ${passwordMinLength} characters.`;
  return "";
}

function validateLoginInput({ email, password }) {
  if (!email || !String(email).trim()) return "Email is required.";
  if (!password) return "Password is required.";
  return "";
}

function validateJwtConfig() {
  if (!process.env.JWT_SECRET) {
    return "Authentication server configuration is missing. Set JWT_SECRET in backend/.env and restart the backend.";
  }

  return "";
}

async function register(req, res, next) {
  try {
    const configError = validateJwtConfig();
    if (configError) return errorResponse(res, 500, configError);

    const validationError = validateRegisterInput(req.body || {});
    if (validationError) return errorResponse(res, 400, validationError);

    const name = String(req.body.name).trim();
    const email = normalizeEmail(req.body.email);
    const existingUser = await userModel.getUserByEmail(email);

    if (existingUser) {
      return errorResponse(res, 409, "An account with this email already exists.");
    }

    // Hash passwords with bcrypt before persistence; plain-text passwords never leave this request.
    const passwordHash = await bcrypt.hash(String(req.body.password), 12);
    const user = await userModel.createUser({ name, email, passwordHash });
    const token = signToken(user);

    return successResponse(res.status(201), { user, token }, "Account created successfully.");
  } catch (error) {
    next(error);
  }
}

async function login(req, res, next) {
  try {
    const configError = validateJwtConfig();
    if (configError) return errorResponse(res, 500, configError);

    const validationError = validateLoginInput(req.body || {});
    if (validationError) return errorResponse(res, 400, validationError);

    const email = normalizeEmail(req.body.email);
    const userWithPassword = await userModel.getUserByEmail(email);

    if (!userWithPassword) {
      return errorResponse(res, 401, "Invalid email or password.");
    }

    // Use a generic credential error so attackers cannot enumerate registered emails.
    const passwordMatches = await bcrypt.compare(String(req.body.password), userWithPassword.password);
    if (!passwordMatches) {
      return errorResponse(res, 401, "Invalid email or password.");
    }

    const user = await userModel.getUserById(userWithPassword.id);
    const token = signToken(user);

    return successResponse(res, { user, token }, "Logged in successfully.");
  } catch (error) {
    next(error);
  }
}

async function me(req, res, next) {
  try {
    const user = await userModel.getUserById(req.user.id);
    if (!user) {
      return errorResponse(res, 404, "User account was not found.");
    }

    return successResponse(res, user, "Current user fetched.");
  } catch (error) {
    next(error);
  }
}

function logout(req, res) {
  // Stateless JWT logout is completed client-side by removing the stored token.
  return successResponse(res, null, "Logged out successfully.");
}

module.exports = {
  register,
  login,
  me,
  logout
};
