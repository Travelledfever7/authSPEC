'use strict';

/**
 * Middleware global de manejo de errores.
 * Sección 13: Todas las respuestas de error siguen el mismo formato JSON.
 *
 * IMPORTANTE: Express identifica un error middleware por tener 4 argumentos.
 * Debe registrarse DESPUÉS de todas las rutas en app.js.
 */
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  // Errores de Sequelize por unicidad (duplicado de email a nivel de BD)
  // Esto actúa como defensa secundaria tras la verificación manual en el service
  if (err.name === 'SequelizeUniqueConstraintError') {
    return res.status(400).json({
      success: false,
      error: {
        code: 'EMAIL_ALREADY_IN_USE',
        message: 'Email already in use',
      },
    });
  }

  // Errores de validación de Sequelize (ej: campos NOT NULL violados)
  if (err.name === 'SequelizeValidationError') {
    const messages = err.errors.map((e) => e.message);
    return res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: messages.join(', '),
      },
    });
  }

  // Errores de negocio lanzados intencionalmente desde los services
  const statusCode = err.statusCode || 500;
  const code = err.code || 'INTERNAL_ERROR';
  const message =
    statusCode === 500
      ? 'An unexpected error occurred. Please try again later.'
      : err.message;

  // Log de errores 500 para diagnóstico (no exponer stack en producción)
  if (statusCode === 500) {
    console.error('[ERROR]', err.message, err.stack);
  }

  return res.status(statusCode).json({
    success: false,
    error: {
      code,
      message,
    },
  });
}

module.exports = { errorHandler };
