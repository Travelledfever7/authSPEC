'use strict';

const jwt = require('jsonwebtoken');
const { JWT_SECRET, JWT_ALGORITHM } = require('../config/jwt.config');

/**
 * Middleware de autenticación JWT.
 * RF-04: Intercepta rutas protegidas `/api/user/*`, valida el token
 * y adjunta el payload decodificado a `req.user`.
 *
 * Diferencia de códigos HTTP (RF-04 / Sección 13.2):
 *  - 401: Token ausente o con firma inválida (no autenticado)
 *  - 403: Token con firma válida pero expirado (autenticado, sin acceso)
 *
 * Edge Case EC-05: El header Authorization puede llegar en distintos
 * formatos ("bearer", "BEARER", etc.). Usamos toLowerCase() para normalizar.
 */
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    return res.status(401).json({
      success: false,
      error: {
        code: 'TOKEN_MISSING',
        message: 'Authorization header is required',
      },
    });
  }

  // Normalizar el esquema Bearer (case-insensitive)
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
    return res.status(401).json({
      success: false,
      error: {
        code: 'TOKEN_MALFORMED',
        message: 'Authorization header format must be: Bearer <token>',
      },
    });
  }

  const token = parts[1];

  // Edge Case EC-06: Token con string vacío después de "Bearer "
  if (!token || token.trim() === '') {
    return res.status(401).json({
      success: false,
      error: {
        code: 'TOKEN_MISSING',
        message: 'Token cannot be empty',
      },
    });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: [JWT_ALGORITHM] });
    req.user = payload;
    next();
  } catch (err) {
    // Distinción entre expirado (403) y firma inválida / malformado (401)
    if (err.name === 'TokenExpiredError') {
      return res.status(403).json({
        success: false,
        error: {
          code: 'TOKEN_EXPIRED',
          message: 'Token has expired. Please log in again.',
        },
      });
    }

    // JsonWebTokenError, NotBeforeError, etc.
    return res.status(401).json({
      success: false,
      error: {
        code: 'TOKEN_INVALID',
        message: 'Invalid token',
      },
    });
  }
}

module.exports = { authenticateToken };
