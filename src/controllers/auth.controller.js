'use strict';

const { validationResult } = require('express-validator');
const { registerUser, loginUser } = require('../services/auth.service');

/**
 * Formatea errores de express-validator al esquema de error estándar del SPEC (Sección 13.1).
 */
function formatValidationErrors(errors) {
  return {
    success: false,
    error: {
      code: 'VALIDATION_ERROR',
      message: errors
        .array()
        .map((e) => e.msg)
        .join(', '),
    },
  };
}

/**
 * POST /api/auth/register
 * RF-01 — Registrar nuevo usuario
 */
async function register(req, res, next) {
  // Verificar errores de validación (express-validator)
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json(formatValidationErrors(errors));
  }

  try {
    const { name, email, password } = req.body;
    const result = await registerUser({ name, email, password });

    return res.status(201).json({
      success: true,
      message: result.message,
      userId: result.userId,
    });
  } catch (err) {
    next(err); // Delegar al errorHandler global
  }
}

/**
 * POST /api/auth/login
 * RF-02 — Inicio de sesión
 */
async function login(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json(formatValidationErrors(errors));
  }

  try {
    const { email, password } = req.body;
    const result = await loginUser({ email, password });

    return res.status(200).json({
      success: true,
      token: result.token,
      expiresIn: result.expiresIn,
    });
  } catch (err) {
    next(err);
  }
}

module.exports = { register, login };
