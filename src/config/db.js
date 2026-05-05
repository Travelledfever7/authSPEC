'use strict';

const { Sequelize } = require('sequelize');
const path = require('path');

const dialect = process.env.DB_DIALECT || 'sqlite';
const storage = process.env.DB_STORAGE || './database.sqlite';

// Soporte para SQLite en memoria durante tests
const isTestEnv = process.env.NODE_ENV === 'test';

const sequelize = new Sequelize({
  dialect,
  storage: isTestEnv ? ':memory:' : path.resolve(storage),
  logging: false, // Desactivar logs SQL en consola (activar con console.log para debug)
});

module.exports = sequelize;
