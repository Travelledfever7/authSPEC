'use strict';

const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/user.model');
const { JWT_SECRET, JWT_EXPIRES_IN, JWT_ALGORITHM } = require('../config/jwt.config');

const BCRYPT_SALT_ROUNDS = 10; // RNF-01: Mínimo 10 salt rounds

/**
 * Registra un nuevo usuario en el sistema.
 * Flujo: CU-01 / RF-01
 *
 * @param {object} params
 * @param {string} params.name    - Nombre completo del usuario
 * @param {string} params.email   - Correo electrónico (debe ser único)
 * @param {string} params.password - Contraseña en texto plano (se hashea aquí)
 * @returns {{ userId: number, message: string }}
 * @throws {Error} Con propiedad `statusCode` 400 si el email ya existe
 */
async function registerUser({ name, email, password }) {
  // Normalizar el email a minúsculas para evitar duplicados por capitalización
  // (Edge Case EC-01: "User@Mail.com" y "user@mail.com" son el mismo correo)
  const normalizedEmail = email.toLowerCase().trim();

  // Verificar unicidad antes de intentar el INSERT para dar un mensaje claro
  const existing = await User.findOne({ where: { email: normalizedEmail } });
  if (existing) {
    const error = new Error('Email already in use');
    error.statusCode = 400;
    error.code = 'EMAIL_ALREADY_IN_USE';
    throw error;
  }

  // Hash de contraseña (SEC-01, RNF-01)
  const password_hash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

  const user = await User.create({
    name: name.trim(),
    email: normalizedEmail,
    password_hash,
  });

  return { userId: user.id, message: 'User created successfully' };
}

/**
 * Autentica un usuario y devuelve un token JWT.
 * Flujo: CU-02 / RF-02
 *
 * NOTA DE SEGURIDAD (SEC-03): Tanto "email no encontrado" como
 * "contraseña incorrecta" devuelven el mismo error HTTP 401 y el mismo
 * mensaje para evitar enumeración de usuarios.
 *
 * @param {object} params
 * @param {string} params.email    - Correo electrónico
 * @param {string} params.password - Contraseña en texto plano
 * @returns {{ token: string, expiresIn: string }}
 * @throws {Error} Con statusCode 401 si las credenciales son inválidas
 */
async function loginUser({ email, password }) {
  const normalizedEmail = email.toLowerCase().trim();

  // Necesitamos password_hash → usamos scope('withPassword')
  const user = await User.scope('withPassword').findOne({
    where: { email: normalizedEmail },
  });

  // SEC-03: No distinguimos entre "email no encontrado" y "contraseña incorrecta"
  if (!user) {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    error.code = 'INVALID_CREDENTIALS';
    throw error;
  }

  const isPasswordValid = await bcrypt.compare(password, user.password_hash);
  if (!isPasswordValid) {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    error.code = 'INVALID_CREDENTIALS';
    throw error;
  }

  // Generar JWT (RNF-02, SEC-02)
  const payload = { userId: user.id, email: user.email };
  const token = jwt.sign(payload, JWT_SECRET, {
    expiresIn: JWT_EXPIRES_IN,
    algorithm: JWT_ALGORITHM,
  });

  return { token, expiresIn: JWT_EXPIRES_IN };
}

module.exports = { registerUser, loginUser };
