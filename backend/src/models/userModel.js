const { run, get } = require("../config/db");

// Public user projection deliberately excludes password hashes from API responses.
const publicFields = "id, name, email, role, created_at AS createdAt, updated_at AS updatedAt";

async function createUser({ name, email, passwordHash, role = "user" }) {
  const result = await run(
    `INSERT INTO users (name, email, password, role)
     VALUES (?, ?, ?, ?)`,
    [name, email.toLowerCase(), passwordHash, role]
  );

  return getUserById(result.id);
}

async function getUserById(id) {
  return get(`SELECT ${publicFields} FROM users WHERE id = ?`, [id]);
}

async function getUserByEmail(email) {
  // Login needs the password hash, so this lookup returns the full row for controller-only use.
  return get("SELECT * FROM users WHERE email = ?", [email.toLowerCase()]);
}

module.exports = {
  createUser,
  getUserById,
  getUserByEmail
};
