'use strict';

/**
 * ================================================================
 * SUITE DE PRUEBAS UNITARIAS — auth.service.js
 * ================================================================
 *
 * Módulo bajo prueba : src/services/auth.service.js
 * Dependencias mock  : user.model, bcryptjs, jsonwebtoken
 * Base de datos      : ninguna (100% mocks)
 *
 * Convención de IDs
 *   T-XX   → caso del SPEC (Sección 12.2)
 *   EC-XX  → edge case identificado en el análisis
 *   SEC-XX → control de seguridad (Sección 11)
 *   RNF-XX → requisito no funcional (Sección 6)
 * ================================================================
 */

process.env.NODE_ENV      = 'test';
process.env.JWT_SECRET    = 'unit_test_secret_key_32_chars_min!!';
process.env.JWT_EXPIRES_IN = '1h';

jest.mock('../../src/config/db', () => ({ define: jest.fn(), sync: jest.fn(), authenticate: jest.fn() }));
jest.mock('../../src/models/user.model', () => ({ findOne: jest.fn(), create: jest.fn(), scope: jest.fn() }));
jest.mock('bcryptjs');
jest.mock('jsonwebtoken');

const bcrypt = require('bcryptjs');
const jwt    = require('jsonwebtoken');
const User   = require('../../src/models/user.model');
const { registerUser, loginUser } = require('../../src/services/auth.service');

const VALID_INPUT = { name: 'Ana Torres', email: 'ana@example.com', password: 'SecurePass99!' };
const DB_USER     = { id: 42, name: 'Ana Torres', email: 'ana@example.com', password_hash: '$2b$10$abc123' };

function mockScopedUser(user) {
  User.scope.mockReturnValue({ findOne: jest.fn().mockResolvedValue(user) });
}

// ════════════════════════════════════════════════════════════════════════
// registerUser
// ════════════════════════════════════════════════════════════════════════
describe('AuthService › registerUser', () => {

  beforeEach(() => jest.clearAllMocks());

  describe('✅ Flujos de éxito', () => {

    test('T-01 | registro exitoso retorna { userId, message }', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      const result = await registerUser(VALID_INPUT);

      expect(result).toEqual({ userId: 1, message: 'User created successfully' });
    });

    test('userId refleja el ID generado por la BD', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 999 });

      const { userId } = await registerUser(VALID_INPUT);

      expect(userId).toBe(999);
    });

    test('message es un string no vacío', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      const { message } = await registerUser(VALID_INPUT);

      expect(typeof message).toBe('string');
      expect(message.length).toBeGreaterThan(0);
    });

  });

  describe('🔄 Normalización de datos de entrada', () => {

    test('EC-01 | email en mayúsculas → findOne recibe email en minúsculas', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser({ ...VALID_INPUT, email: 'ANA@EXAMPLE.COM' });

      expect(User.findOne).toHaveBeenCalledWith(
        expect.objectContaining({ where: { email: 'ana@example.com' } })
      );
    });

    test('EC-01 | email con capitalización mixta → User.create recibe email en minúsculas', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser({ ...VALID_INPUT, email: 'Ana@Example.Com' });

      expect(User.create.mock.calls[0][0].email).toBe('ana@example.com');
    });

    test('EC-09 | name con espacios sobrantes → User.create recibe name con trim()', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser({ ...VALID_INPUT, name: '  Ana Torres  ' });

      expect(User.create.mock.calls[0][0].name).toBe('Ana Torres');
    });

    test('email en User.create siempre es lowercase — invariante de datos', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser({ ...VALID_INPUT, email: 'TEST@DOMAIN.ORG' });

      expect(User.create.mock.calls[0][0].email).toBe('test@domain.org');
    });

  });

  describe('🔒 Seguridad — Hash de contraseña', () => {

    test('RNF-01 | bcrypt.hash se invoca con exactamente 10 salt rounds', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser(VALID_INPUT);

      expect(bcrypt.hash).toHaveBeenCalledWith(VALID_INPUT.password, 10);
    });

    test('SEC-01 | User.create recibe password_hash, nunca la contraseña en texto plano', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$real_hash_value');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser(VALID_INPUT);

      const args = User.create.mock.calls[0][0];
      expect(args.password_hash).toBe('$2b$10$real_hash_value');
      expect(args).not.toHaveProperty('password');
    });

    test('el password_hash en User.create es el valor retornado por bcrypt', async () => {
      const expectedHash = '$2b$10$unique_hash_XYZ_123';
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue(expectedHash);
      User.create.mockResolvedValue({ id: 1 });

      await registerUser(VALID_INPUT);

      expect(User.create.mock.calls[0][0].password_hash).toBe(expectedHash);
    });

    test('bcrypt.hash recibe la contraseña original sin modificar', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockResolvedValue({ id: 1 });

      await registerUser({ ...VALID_INPUT, password: 'MyP@ss#123!' });

      expect(bcrypt.hash).toHaveBeenCalledWith('MyP@ss#123!', 10);
    });

  });

  describe('📋 Orden de operaciones', () => {

    test('verifica email duplicado ANTES de hashear la contraseña', async () => {
      const order = [];
      User.findOne.mockImplementation(() => { order.push('findOne'); return Promise.resolve(null); });
      bcrypt.hash.mockImplementation(() => { order.push('bcrypt.hash'); return Promise.resolve('$2b$10$h'); });
      User.create.mockResolvedValue({ id: 1 });

      await registerUser(VALID_INPUT);

      expect(order.indexOf('findOne')).toBeLessThan(order.indexOf('bcrypt.hash'));
    });

    test('hashea la contraseña ANTES de llamar a User.create', async () => {
      const order = [];
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockImplementation(() => { order.push('bcrypt.hash'); return Promise.resolve('$2b$10$h'); });
      User.create.mockImplementation(() => { order.push('create'); return Promise.resolve({ id: 1 }); });

      await registerUser(VALID_INPUT);

      expect(order.indexOf('bcrypt.hash')).toBeLessThan(order.indexOf('create'));
    });

  });

  describe('❌ Flujos de error', () => {

    test('T-02 | email duplicado → lanza error 400 EMAIL_ALREADY_IN_USE', async () => {
      User.findOne.mockResolvedValue(DB_USER);

      await expect(registerUser(VALID_INPUT)).rejects.toMatchObject({
        message:    'Email already in use',
        statusCode: 400,
        code:       'EMAIL_ALREADY_IN_USE',
      });
    });

    test('EC-01 | email duplicado en mayúsculas → también lanza EMAIL_ALREADY_IN_USE', async () => {
      User.findOne.mockResolvedValue(DB_USER);

      await expect(
        registerUser({ ...VALID_INPUT, email: 'ANA@EXAMPLE.COM' })
      ).rejects.toMatchObject({ code: 'EMAIL_ALREADY_IN_USE', statusCode: 400 });
    });

    test('email duplicado → NO invoca bcrypt.hash', async () => {
      User.findOne.mockResolvedValue(DB_USER);

      await expect(registerUser(VALID_INPUT)).rejects.toThrow();
      expect(bcrypt.hash).not.toHaveBeenCalled();
    });

    test('email duplicado → NO invoca User.create', async () => {
      User.findOne.mockResolvedValue(DB_USER);

      await expect(registerUser(VALID_INPUT)).rejects.toThrow();
      expect(User.create).not.toHaveBeenCalled();
    });

    test('error de bcrypt.hash se propaga sin modificación', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockRejectedValue(new Error('bcrypt internal failure'));

      await expect(registerUser(VALID_INPUT)).rejects.toThrow('bcrypt internal failure');
    });

    test('error de User.create (BD caída) se propaga correctamente', async () => {
      User.findOne.mockResolvedValue(null);
      bcrypt.hash.mockResolvedValue('$2b$10$hashed');
      User.create.mockRejectedValue(new Error('SQLITE_BUSY: database is locked'));

      await expect(registerUser(VALID_INPUT)).rejects.toThrow('SQLITE_BUSY');
    });

    test('error de User.findOne (timeout) se propaga correctamente', async () => {
      User.findOne.mockRejectedValue(new Error('Connection timeout'));

      await expect(registerUser(VALID_INPUT)).rejects.toThrow('Connection timeout');
    });

  });

});

// ════════════════════════════════════════════════════════════════════════
// loginUser
// ════════════════════════════════════════════════════════════════════════
describe('AuthService › loginUser', () => {

  beforeEach(() => jest.clearAllMocks());

  describe('✅ Flujos de éxito', () => {

    test('T-06 | credenciales correctas → retorna { token, expiresIn }', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('signed.jwt.token');

      const result = await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      expect(result).toEqual({ token: 'signed.jwt.token', expiresIn: '1h' });
    });

    test('el token retornado es el valor exacto producido por jwt.sign', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('mi.token.unico.123');

      const { token } = await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      expect(token).toBe('mi.token.unico.123');
    });

    test('expiresIn es el valor de la variable de entorno JWT_EXPIRES_IN', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      const { expiresIn } = await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      expect(expiresIn).toBe(process.env.JWT_EXPIRES_IN);
    });

  });

  describe('🔒 Seguridad', () => {

    test('SEC-07 | usa User.scope("withPassword") para obtener el hash', async () => {
      const scopedFindOne = jest.fn().mockResolvedValue(DB_USER);
      User.scope.mockReturnValue({ findOne: scopedFindOne });
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      expect(User.scope).toHaveBeenCalledWith('withPassword');
      expect(scopedFindOne).toHaveBeenCalledTimes(1);
    });

    test('el payload JWT contiene userId y email del usuario', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      const [payload] = jwt.sign.mock.calls[0];
      expect(payload).toHaveProperty('userId', DB_USER.id);
      expect(payload).toHaveProperty('email',  DB_USER.email);
    });

    test('SEC-07 | el payload JWT NO contiene password_hash', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      const [payload] = jwt.sign.mock.calls[0];
      expect(payload).not.toHaveProperty('password_hash');
      expect(payload).not.toHaveProperty('password');
    });

    test('RNF-02 | JWT firmado con algoritmo HS256', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      const [,, options] = jwt.sign.mock.calls[0];
      expect(options.algorithm).toBe('HS256');
    });

    test('RNF-02 | JWT firmado con expiración de 1h', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password });

      const [,, options] = jwt.sign.mock.calls[0];
      expect(options.expiresIn).toBe('1h');
    });

    test('bcrypt.compare recibe la contraseña en texto plano y el hash de BD', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: VALID_INPUT.email, password: 'SecurePass99!' });

      expect(bcrypt.compare).toHaveBeenCalledWith('SecurePass99!', DB_USER.password_hash);
    });

  });

  describe('🔄 Normalización de datos', () => {

    test('EC-04 | email en mayúsculas → findOne recibe email en minúsculas', async () => {
      const scopedFindOne = jest.fn().mockResolvedValue(DB_USER);
      User.scope.mockReturnValue({ findOne: scopedFindOne });
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      await loginUser({ email: 'ANA@EXAMPLE.COM', password: VALID_INPUT.password });

      expect(scopedFindOne).toHaveBeenCalledWith(
        expect.objectContaining({ where: { email: 'ana@example.com' } })
      );
    });

    test('EC-04 | email con capitalización mixta → login exitoso', async () => {
      const scopedFindOne = jest.fn().mockResolvedValue(DB_USER);
      User.scope.mockReturnValue({ findOne: scopedFindOne });
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockReturnValue('token');

      const result = await loginUser({ email: 'Ana@Example.Com', password: VALID_INPUT.password });

      expect(result.token).toBe('token');
    });

  });

  describe('❌ Flujos de error', () => {

    test('T-08 | email no registrado → lanza 401 INVALID_CREDENTIALS', async () => {
      mockScopedUser(null);

      await expect(
        loginUser({ email: 'noexiste@example.com', password: 'cualquiera' })
      ).rejects.toMatchObject({ statusCode: 401, code: 'INVALID_CREDENTIALS' });
    });

    test('T-07 | contraseña incorrecta → lanza 401 INVALID_CREDENTIALS', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(false);

      await expect(
        loginUser({ email: VALID_INPUT.email, password: 'WrongPass!' })
      ).rejects.toMatchObject({ statusCode: 401, code: 'INVALID_CREDENTIALS' });
    });

    test('SEC-03 | email inexistente y contraseña incorrecta producen el mismo mensaje (anti-enumeración)', async () => {
      mockScopedUser(null);
      let err1;
      try { await loginUser({ email: 'no@existe.com', password: 'x' }); } catch (e) { err1 = e; }

      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(false);
      let err2;
      try { await loginUser({ email: VALID_INPUT.email, password: 'wrong' }); } catch (e) { err2 = e; }

      expect(err1.message).toBe(err2.message);
      expect(err1.statusCode).toBe(err2.statusCode);
      expect(err1.code).toBe(err2.code);
    });

    test('SEC-03 | mensaje de error no revela si el email existe', async () => {
      mockScopedUser(null);
      let err;
      try { await loginUser({ email: 'no@existe.com', password: 'x' }); } catch (e) { err = e; }

      const msg = err.message.toLowerCase();
      // The message should not hint at which specific field is wrong
      expect(msg).not.toContain('not found');
      expect(msg).not.toContain('incorrect');
      expect(msg).not.toContain('not found');
    });

    test('email no encontrado → NO llama a bcrypt.compare (optimización)', async () => {
      mockScopedUser(null);

      await expect(loginUser({ email: 'no@existe.com', password: 'x' })).rejects.toThrow();
      expect(bcrypt.compare).not.toHaveBeenCalled();
    });

    test('contraseña incorrecta → NO genera token JWT', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(false);

      await expect(loginUser({ email: VALID_INPUT.email, password: 'wrong' })).rejects.toThrow();
      expect(jwt.sign).not.toHaveBeenCalled();
    });

    test('email no encontrado → NO genera token JWT', async () => {
      mockScopedUser(null);

      await expect(loginUser({ email: 'no@existe.com', password: 'x' })).rejects.toThrow();
      expect(jwt.sign).not.toHaveBeenCalled();
    });

    test('error de bcrypt.compare se propaga sin modificación', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockRejectedValue(new Error('bcrypt crashed'));

      await expect(
        loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password })
      ).rejects.toThrow('bcrypt crashed');
    });

    test('error de jwt.sign en runtime se propaga correctamente', async () => {
      mockScopedUser(DB_USER);
      bcrypt.compare.mockResolvedValue(true);
      jwt.sign.mockImplementation(() => { throw new Error('jwt sign failed'); });

      await expect(
        loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password })
      ).rejects.toThrow('jwt sign failed');
    });

    test('error de BD en findOne se propaga correctamente', async () => {
      User.scope.mockReturnValue({ findOne: jest.fn().mockRejectedValue(new Error('DB connection lost')) });

      await expect(
        loginUser({ email: VALID_INPUT.email, password: VALID_INPUT.password })
      ).rejects.toThrow('DB connection lost');
    });

  });

});
