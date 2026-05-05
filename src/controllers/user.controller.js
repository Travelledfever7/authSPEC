'use strict';

const { getUserProfile } = require('../services/user.service');

/**
 * GET /api/user/profile
 * RF-03 — Consultar perfil autenticado
 *
 * El middleware `authenticateToken` ya validó el JWT y adjuntó
 * el payload en `req.user` antes de llegar aquí.
 */
async function getProfile(req, res, next) {
  try {
    // req.user.userId fue extraído del payload JWT por el middleware
    const profile = await getUserProfile(req.user.userId);
    return res.status(200).json({
      success: true,
      data: profile,
    });
  } catch (err) {
    next(err);
  }
}

module.exports = { getProfile };
