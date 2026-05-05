'use strict';

const User = require('../models/user.model');

/**
 * Obtiene el perfil de un usuario por su ID.
 * Flujo: CU-03 / RF-03
 *
 * El defaultScope del modelo ya excluye `password_hash` (SEC-07).
 *
 * @param {number} userId - ID del usuario extraído del JWT payload
 * @returns {{ id, name, email, createdAt: Date }}
 * @throws {Error} Con statusCode 404 si el usuario no existe en BD
 *
 * Edge Case EC-07: El token puede ser válido (firma correcta, no expirado)
 * pero el usuario fue eliminado de la BD entre la emisión y el uso del token.
 * En ese caso retornamos 404, no 401, porque la autenticación fue exitosa.
 */
async function getUserProfile(userId) {
  const user = await User.findByPk(userId, {
    attributes: ['id', 'name', 'email', 'created_at'],
  });

  if (!user) {
    const error = new Error('User not found');
    error.statusCode = 404;
    error.code = 'USER_NOT_FOUND';
    throw error;
  }

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    createdAt: user.created_at,
  };
}

module.exports = { getUserProfile };
