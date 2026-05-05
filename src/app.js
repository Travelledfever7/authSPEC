'use strict';

require('dotenv').config();

const express = require('express');
const sequelize = require('./config/db');
// Importar modelos para que Sequelize los registre antes del sync
require('./models/user.model');

const authRoutes = require('./routes/auth.routes');
const userRoutes = require('./routes/user.routes');
const { errorHandler } = require('./middlewares/error.middleware');

const app = express();

// ─── Middlewares globales ──────────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// SEC-08: CORS básico (orígenes confiables según entorno)
// En producción, reemplazar '*' con dominios específicos
if (process.env.NODE_ENV !== 'production') {
  app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });
}

// ─── Rutas ────────────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);  // RF-01, RF-02
app.use('/api/user', userRoutes);  // RF-03, RF-04

// Health check (útil para orquestadores, no requerido en SPEC pero buena práctica)
app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'auth-microservice' });
});

// Ruta no encontrada (404)
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: {
      code: 'NOT_FOUND',
      message: `Route ${req.method} ${req.path} not found`,
    },
  });
});

// ─── Error handler global (debe ir al final) ──────────────────────────────
app.use(errorHandler);

// ─── Inicialización ───────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;

async function start() {
  try {
    // Sincronizar modelos con la BD (crea tablas si no existen)
    await sequelize.sync({ alter: false });
    console.log('✅ Database synchronized successfully');

    app.listen(PORT, () => {
      console.log(`🚀 Auth microservice running on port ${PORT} [${process.env.NODE_ENV}]`);
    });
  } catch (err) {
    console.error('❌ Failed to start the service:', err.message);
    process.exit(1);
  }
}

// Solo arrancar el servidor si este archivo es el punto de entrada (no en tests)
if (require.main === module) {
  start();
}

module.exports = { app, start };
