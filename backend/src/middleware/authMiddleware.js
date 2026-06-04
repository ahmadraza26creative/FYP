const jwt = require("jsonwebtoken");
const { errorResponse } = require("../utils/helpers");

function protect(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const [scheme, token] = authHeader.split(" ");

  // Protected API routes require a standard Authorization: Bearer <token> header.
  if (scheme !== "Bearer" || !token) {
    return errorResponse(res, 401, "Authentication token is required.");
  }

  if (!process.env.JWT_SECRET) {
    return errorResponse(res, 500, "Authentication server configuration is missing. Set JWT_SECRET in backend/.env and restart the backend.");
  }

  // Verify JWT integrity/expiry and expose the decoded user claims to downstream handlers.
  jwt.verify(token, process.env.JWT_SECRET, (error, decoded) => {
    if (error?.name === "TokenExpiredError") {
      return errorResponse(res, 401, "Authentication token has expired.");
    }

    if (error) {
      return errorResponse(res, 401, "Authentication token is invalid.");
    }

    req.user = decoded;
    return next();
  });
}

module.exports = {
  protect
};
