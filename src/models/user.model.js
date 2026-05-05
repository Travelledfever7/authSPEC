'use strict';

const { DataTypes } = require('sequelize');
const sequelize = require('../config/db');

/**
 * Modelo de usuario.
 * Mapea a la tabla `users` definida en la sección 8.1 del SPEC.
 *
 * NOTA DE SEGURIDAD (SEC-07): El campo `password_hash` se excluye
 * explícitamente en defaultScope para que nunca aparezca en respuestas.
 * Usamos `scope('withPassword')` solo internamente para la comparación en login.
 */
const User = sequelize.define(
  'User',
  {
    id: {
      type: DataTypes.INTEGER,
      primaryKey: true,
      autoIncrement: true,
    },
    name: {
      type: DataTypes.STRING(100),
      allowNull: false,
      validate: {
        notEmpty: { msg: 'Name cannot be empty' },
        len: { args: [2, 100], msg: 'Name must be between 2 and 100 characters' },
      },
    },
    email: {
      type: DataTypes.STRING(255),
      allowNull: false,
      unique: {
        name: 'users_email_unique',
        msg: 'Email already in use',
      },
      validate: {
        isEmail: { msg: 'Invalid email format' },
        notEmpty: { msg: 'Email cannot be empty' },
      },
    },
    password_hash: {
      type: DataTypes.STRING(255),
      allowNull: false,
    },
    created_at: {
      type: DataTypes.DATE,
      defaultValue: DataTypes.NOW,
    },
    updated_at: {
      type: DataTypes.DATE,
      defaultValue: DataTypes.NOW,
    },
  },
  {
    tableName: 'users',
    timestamps: true,
    createdAt: 'created_at',
    updatedAt: 'updated_at',
    // El scope por defecto excluye password_hash de todos los queries (SEC-07)
    defaultScope: {
      attributes: { exclude: ['password_hash'] },
    },
    // Scope especial para uso INTERNO en autenticación
    scopes: {
      withPassword: {
        attributes: { include: ['password_hash'] },
      },
    },
  }
);

module.exports = User;
