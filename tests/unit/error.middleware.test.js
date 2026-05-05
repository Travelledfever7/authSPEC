'use strict';

/**
 * ================================================================
 * SUITE DE PRUEBAS UNITARIAS — error.middleware.js
 * ================================================================
 *
 * Módulo bajo prueba : src/middlewares/error.middleware.js
 * Dependencias mock  : ninguna
 *
 * Verifica que el handler global:
 *   - Mapea cada tipo de error al HTTP correcto
 *   - Usa siempre el formato estándar del SPEC (Sección 13.1)
 *   - Oculta detalles internos en errores 500
 *   - Maneja correctamente errores de Sequelize
 * ================================================================
 */

process.env.NODE_ENV   = 'test';
process.env.JWT_SECRET = 'unit_test_secret_key_32_chars_min!!';

const { errorHandler } = require('../../src/middlewares/error.middleware');

function makeRes() {
  return {
    status: jest.fn().mockReturnThis(),
    json:   jest.fn().mockReturnThis(),
  };
}

function businessError(message, statusCode, code) {
  return Object.assign(new Error(message), { statusCode, code });
}

const req  = {};
const next = jest.fn();

beforeAll(() => jest.spyOn(console, 'error').mockImplementation(() => {}));
afterAll(()  => console.error.mockRestore());
beforeEach(() => jest.clearAllMocks());

// ════════════════════════════════════════════════════════════════════════
// Errores de negocio
// ════════════════════════════════════════════════════════════════════════
describe('ErrorMiddleware › errorHandler — Errores de negocio', () => {

  test('400 EMAIL_ALREADY_IN_USE → HTTP 400 con código y mensaje exactos', () => {
    const err = businessError('Email already in use', 400, 'EMAIL_ALREADY_IN_USE');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({
      success: false,
      error:   { code: 'EMAIL_ALREADY_IN_USE', message: 'Email already in use' },
    });
  });

  test('400 VALIDATION_ERROR → HTTP 400', () => {
    const err = businessError('Password must be at least 8 characters', 400, 'VALIDATION_ERROR');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].error.code).toBe('VALIDATION_ERROR');
  });

  test('401 INVALID_CREDENTIALS → HTTP 401 con código y mensaje exactos', () => {
    const err = businessError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({
      success: false,
      error:   { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
    });
  });

  test('404 USER_NOT_FOUND → HTTP 404 con código correcto', () => {
    const err = businessError('User not found', 404, 'USER_NOT_FOUND');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(404);
    expect(res.json).toHaveBeenCalledWith({
      success: false,
      error:   { code: 'USER_NOT_FOUND', message: 'User not found' },
    });
  });

  test('el mensaje del error de negocio llega al cliente sin modificación', () => {
    const err = businessError('Mi mensaje personalizado', 400, 'CUSTOM_CODE');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.json.mock.calls[0][0].error.message).toBe('Mi mensaje personalizado');
  });

});

// ════════════════════════════════════════════════════════════════════════
// Errores de Sequelize
// ════════════════════════════════════════════════════════════════════════
describe('ErrorMiddleware › errorHandler — Errores de Sequelize', () => {

  test('SequelizeUniqueConstraintError → HTTP 400 EMAIL_ALREADY_IN_USE', () => {
    const err = Object.assign(new Error('Unique constraint'), { name: 'SequelizeUniqueConstraintError' });
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({
      success: false,
      error:   { code: 'EMAIL_ALREADY_IN_USE', message: 'Email already in use' },
    });
  });

  test('SequelizeValidationError con un error → mensaje único', () => {
    const err = { name: 'SequelizeValidationError', errors: [{ message: 'Email is invalid' }] };
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].error.code).toBe('VALIDATION_ERROR');
    expect(res.json.mock.calls[0][0].error.message).toBe('Email is invalid');
  });

  test('SequelizeValidationError con múltiples errores → mensajes concatenados con coma', () => {
    const err = {
      name:   'SequelizeValidationError',
      errors: [{ message: 'Email is invalid' }, { message: 'Name is required' }],
    };
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.json.mock.calls[0][0].error.message).toBe('Email is invalid, Name is required');
  });

  test('SequelizeValidationError → HTTP 400 con código VALIDATION_ERROR', () => {
    const err = { name: 'SequelizeValidationError', errors: [{ message: 'error' }] };
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].error.code).toBe('VALIDATION_ERROR');
  });

});

// ════════════════════════════════════════════════════════════════════════
// Errores internos (500)
// ════════════════════════════════════════════════════════════════════════
describe('ErrorMiddleware › errorHandler — Errores 500', () => {

  test('error sin statusCode → HTTP 500', () => {
    const err = new Error('unexpected crash');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.status).toHaveBeenCalledWith(500);
  });

  test('error 500 → mensaje genérico al cliente, no los detalles internos', () => {
    const err = new Error('Sensitive: DB password is abc123');
    const res = makeRes();

    errorHandler(err, req, res, next);

    const message = res.json.mock.calls[0][0].error.message;
    expect(message).not.toContain('Sensitive');
    expect(message).not.toContain('abc123');
    expect(message).toContain('unexpected error');
  });

  test('error 500 → código INTERNAL_ERROR', () => {
    const err = new Error('boom');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(res.json.mock.calls[0][0].error.code).toBe('INTERNAL_ERROR');
  });

  test('error 500 → llama a console.error para logging interno', () => {
    const err = new Error('internal detail');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(console.error).toHaveBeenCalled();
  });

  test('error con statusCode 500 explícito → también oculta el mensaje real', () => {
    const err = Object.assign(new Error('DB credentials leaked'), { statusCode: 500 });
    const res = makeRes();

    errorHandler(err, req, res, next);

    const message = res.json.mock.calls[0][0].error.message;
    expect(message).not.toContain('DB credentials leaked');
  });

  test('error de negocio (4xx) → NO llama a console.error', () => {
    const err = businessError('Email already in use', 400, 'EMAIL_ALREADY_IN_USE');
    const res = makeRes();

    errorHandler(err, req, res, next);

    expect(console.error).not.toHaveBeenCalled();
  });

});

// ════════════════════════════════════════════════════════════════════════
// Formato estándar de respuesta (Sección 13.1 del SPEC)
// ════════════════════════════════════════════════════════════════════════
describe('ErrorMiddleware › errorHandler — Formato de respuesta (Sección 13.1)', () => {

  test('todas las respuestas de error tienen success: false', () => {
    const cases = [
      businessError('e', 400, 'X'),
      businessError('e', 401, 'X'),
      businessError('e', 404, 'X'),
      new Error('unexpected'),
      { name: 'SequelizeUniqueConstraintError', errors: [] },
    ];

    for (const err of cases) {
      const res = makeRes();
      errorHandler(err, req, res, next);
      expect(res.json.mock.calls[0][0].success).toBe(false);
      jest.clearAllMocks();
    }
  });

  test('todas las respuestas tienen la estructura { success, error: { code, message } }', () => {
    const err = businessError('msg', 400, 'SOME_CODE');
    const res = makeRes();

    errorHandler(err, req, res, next);

    const body = res.json.mock.calls[0][0];
    expect(body).toHaveProperty('success', false);
    expect(body).toHaveProperty('error');
    expect(body.error).toHaveProperty('code');
    expect(body.error).toHaveProperty('message');
    expect(typeof body.error.code).toBe('string');
    expect(typeof body.error.message).toBe('string');
  });

  test('la respuesta no contiene campos adicionales más allá de success y error', () => {
    const err = businessError('msg', 400, 'CODE');
    const res = makeRes();

    errorHandler(err, req, res, next);

    const keys = Object.keys(res.json.mock.calls[0][0]);
    expect(keys.sort()).toEqual(['error', 'success']);
  });

  test('el handler siempre llama a res.status() con un número', () => {
    const cases = [
      businessError('e', 400, 'X'),
      new Error('unexpected'),
    ];

    for (const err of cases) {
      const res = makeRes();
      errorHandler(err, req, res, next);
      const statusArg = res.status.mock.calls[0][0];
      expect(typeof statusArg).toBe('number');
      expect(statusArg).toBeGreaterThanOrEqual(400);
      jest.clearAllMocks();
    }
  });

});
