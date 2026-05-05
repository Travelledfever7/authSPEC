'use strict';

const { Router } = require('express');
const { body } = require('express-validator');
const { register, login } = require('../controllers/auth.controller');

const router = Router();

/**
 * Reglas de validación para registro (CU-01):
 *  - name: requerido, entre 2 y 100 caracteres
 *  - email: formato válido
 *  - password: mínimo 8 caracteres (CU-01 flujo alternativo 2b)
 *
 * Edge Case EC-02: Validar también longitud máxima de password
 * para evitar ataques de DoS por bcrypt con strings muy largos (>72 bytes).
 * bcrypt trunca silenciosamente a 72 bytes, lo que puede causar colisiones
 * entre contraseñas muy largas. Limitamos a 128 caracteres.
 */
const registerValidators = [
  body('name')
    .trim()
    .notEmpty()
    .withMessage('Name is required')
    .isLength({ min: 2, max: 100 })
    .withMessage('Name must be between 2 and 100 characters'),

  body('email')
    .trim()
    .notEmpty()
    .withMessage('Email is required')
    .isEmail()
    .withMessage('Invalid email format')
    .normalizeEmail(),

  body('password')
    .notEmpty()
    .withMessage('Password is required')
    .isLength({ min: 8 })
    .withMessage('Password must be at least 8 characters')
    .isLength({ max: 128 })
    .withMessage('Password must not exceed 128 characters'),
];

const loginValidators = [
  body('email')
    .trim()
    .notEmpty()
    .withMessage('Email is required')
    .isEmail()
    .withMessage('Invalid email format')
    .normalizeEmail(),

  body('password').notEmpty().withMessage('Password is required'),
];

// POST /api/auth/register — RF-01
router.post('/register', registerValidators, register);

// POST /api/auth/login — RF-02
router.post('/login', loginValidators, login);

module.exports = router;
