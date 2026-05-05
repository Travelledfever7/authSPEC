'use strict';

const { Router } = require('express');
const { authenticateToken } = require('../middlewares/auth.middleware');
const { getProfile } = require('../controllers/user.controller');

const router = Router();

/**
 * RF-04: El middleware `authenticateToken` se aplica a TODAS las rutas
 * bajo `/api/user/*` conforme especifica el SPEC.
 */
router.use(authenticateToken);

// GET /api/user/profile — RF-03
router.get('/profile', getProfile);

module.exports = router;
