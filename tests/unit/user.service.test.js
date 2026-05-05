'use strict';

/**
 * ================================================================
 * SUITE DE PRUEBAS UNITARIAS — user.service.js
 * ================================================================
 *
 * Módulo bajo prueba : src/services/user.service.js
 * Dependencias mock  : user.model
 *
 * Cubre: éxito, usuario no encontrado (404),
 *        edge case EC-07 (token válido de usuario borrado),
 *        exclusión de password_hash (SEC-07).
 * ================================================================
 */

process.env.NODE_ENV   = 'test';
process.env.JWT_SECRET = 'unit_test_secret_key_32_chars_min!!';

jest.mock('../../src/config/db', () => ({ define: jest.fn(), sync: jest.fn() }));
jest.mock('../../src/models/user.model', () => ({ findByPk: jest.fn() }));

const User = require('../../src/models/user.model');
const { getUserProfile } = require('../../src/services/user.service');

const DB_USER = {
  id:         42,
  name:       'Ana Torres',
  email:      'ana@example.com',
  created_at: new Date('2025-01-15T10:00:00Z'),
};

describe('UserService › getUserProfile', () => {

  beforeEach(() => jest.clearAllMocks());

  describe('✅ Flujos de éxito', () => {

    test('T-09 | devuelve el perfil mapeado correctamente', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      const result = await getUserProfile(42);

      expect(result).toEqual({
        id:        42,
        name:      'Ana Torres',
        email:     'ana@example.com',
        createdAt: DB_USER.created_at,
      });
    });

    test('llama a findByPk con el userId correcto', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      await getUserProfile(42);

      expect(User.findByPk).toHaveBeenCalledWith(42, expect.any(Object));
    });

    test('llama a findByPk exactamente una vez por invocación', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      await getUserProfile(42);

      expect(User.findByPk).toHaveBeenCalledTimes(1);
    });

    test('el campo createdAt del resultado refleja el created_at de BD', async () => {
      const date = new Date('2024-06-01T08:30:00Z');
      User.findByPk.mockResolvedValue({ ...DB_USER, created_at: date });

      const { createdAt } = await getUserProfile(42);

      expect(createdAt).toEqual(date);
    });

    test('solicita solo los atributos necesarios: id, name, email, created_at', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      await getUserProfile(42);

      const [, options] = User.findByPk.mock.calls[0];
      expect(options.attributes).toEqual(['id', 'name', 'email', 'created_at']);
    });

    test('T-12 | el resultado NO contiene password_hash (SEC-07)', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      const result = await getUserProfile(42);

      expect(result).not.toHaveProperty('password_hash');
      expect(result).not.toHaveProperty('password');
    });

    test('T-12 | password_hash no aparece serializado en JSON (SEC-07)', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      const result = await getUserProfile(42);

      expect(JSON.stringify(result)).not.toContain('password');
    });

    test('el resultado tiene exactamente los campos { id, name, email, createdAt }', async () => {
      User.findByPk.mockResolvedValue(DB_USER);

      const result = await getUserProfile(42);
      const keys   = Object.keys(result).sort();

      expect(keys).toEqual(['createdAt', 'email', 'id', 'name']);
    });

  });

  describe('❌ Flujos de error', () => {

    test('usuario inexistente → lanza error 404 USER_NOT_FOUND', async () => {
      User.findByPk.mockResolvedValue(null);

      await expect(getUserProfile(999)).rejects.toMatchObject({
        message:    'User not found',
        statusCode: 404,
        code:       'USER_NOT_FOUND',
      });
    });

    test('EC-07 | token válido de usuario eliminado → lanza 404, no 401', async () => {
      // El JWT pasó el middleware (firma válida, no expirado) pero el
      // usuario fue eliminado de la BD entre la emisión y el uso del token.
      User.findByPk.mockResolvedValue(null);

      const err = await getUserProfile(99).catch((e) => e);

      expect(err.statusCode).toBe(404);
      expect(err.statusCode).not.toBe(401);
      expect(err.statusCode).not.toBe(403);
    });

    test('EC-07 | el código de error es USER_NOT_FOUND, no TOKEN_INVALID', async () => {
      User.findByPk.mockResolvedValue(null);

      const err = await getUserProfile(99).catch((e) => e);

      expect(err.code).toBe('USER_NOT_FOUND');
      expect(err.code).not.toBe('TOKEN_INVALID');
    });

    test('error de BD en findByPk se propaga sin modificación', async () => {
      User.findByPk.mockRejectedValue(new Error('DB timeout'));

      await expect(getUserProfile(1)).rejects.toThrow('DB timeout');
    });

    test('error inesperado de BD no es enmascarado como 404', async () => {
      const dbError = new Error('Connection lost');
      User.findByPk.mockRejectedValue(dbError);

      const err = await getUserProfile(1).catch((e) => e);

      // No debe convertirse en 404 — debe propagarse tal cual
      expect(err.message).toBe('Connection lost');
      expect(err.statusCode).toBeUndefined();
    });

  });

});
