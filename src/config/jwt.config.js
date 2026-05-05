'use strict';

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

// Guardia de seguridad: el secreto debe estar definido antes de iniciar
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is not set. Refusing to start.');
}

// En producción, el secreto debe tener al menos 32 caracteres (RNF-02 / SEC-05)
if (process.env.NODE_ENV === 'production' && JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be at least 32 characters long in production.');
}

module.exports = {
  JWT_SECRET,
  JWT_EXPIRES_IN,
  JWT_ALGORITHM: 'HS256',
};
