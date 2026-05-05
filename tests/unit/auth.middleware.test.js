'use strict';

/**
 * ================================================================
 * SUITE DE PRUEBAS UNITARIAS — auth.middleware.js
 * ================================================================
 *
 * Módulo bajo prueba : src/middlewares/auth.middleware.js
 * Dependencias mock  : jsonwebtoken
 * Estrategia         : req/res/next simulados manualmente
 *
 * Sin base de datos — aislamiento total, ejecución < 1ms por test.
 * ================================================================
 */

process.env.NODE_ENV      = 'test';
process.env.JWT_SECRET    = 'unit_test_secret_key_32_chars_min!!';
process.env.JWT_EXPIRES_IN = '1h';

jest.mock('jsonwebtoken');

const jwt = require('jsonwebtoken');
const { authenticateToken } = require('../../src/middlewares/auth.middleware');

function makeContext(authHeader) {
  const req  = { headers: {} };
  if (authHeader !== undefined) req.headers['authorization'] = authHeader;
  const res  = { status: jest.fn().mockReturnThis(), json: jest.fn().mockReturnThis() };
  const next = jest.fn();
  return { req, res, next };
}

// ════════════════════════════════════════════════════════════════════════
// authenticateToken
// ════════════════════════════════════════════════════════════════════════
describe('AuthMiddleware › authenticateToken', () => {

  beforeEach(() => jest.clearAllMocks());

  describe('✅ Flujos de éxito', () => {

    test('token válido → llama next() exactamente una vez', () => {
      jwt.verify.mockReturnValue({ userId: 1, email: 'user@example.com' });

      const { req, res, next } = makeContext('Bearer valid.jwt.token');
      authenticateToken(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
    });

    test('token válido → adjunta el payload a req.user', () => {
      const payload = { userId: 7, email: 'user@example.com' };
      jwt.verify.mockReturnValue(payload);

      const { req, res, next } = makeContext('Bearer valid.jwt.token');
      authenticateToken(req, res, next);

      expect(req.user).toEqual(payload);
    });

    test('token válido → NO llama a res.status ni res.json', () => {
      jwt.verify.mockReturnValue({ userId: 1, email: 'x@x.com' });

      const { req, res, next } = makeContext('Bearer valid.token');
      authenticateToken(req, res, next);

      expect(res.status).not.toHaveBeenCalled();
      expect(res.json).not.toHaveBeenCalled();
    });

    test('EC-05 | esquema "bearer" en minúsculas → aceptado (case-insensitive)', () => {
      jwt.verify.mockReturnValue({ userId: 2, email: 'x@x.com' });

      const { req, res, next } = makeContext('bearer valid.token');
      authenticateToken(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      expect(res.status).not.toHaveBeenCalled();
    });

    test('EC-05 | esquema "BEARER" en mayúsculas → aceptado (case-insensitive)', () => {
      jwt.verify.mockReturnValue({ userId: 3, email: 'x@x.com' });

      const { req, res, next } = makeContext('BEARER valid.token');
      authenticateToken(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
    });

    test('EC-05 | esquema "Bearer" con capitalización mixta → aceptado', () => {
      jwt.verify.mockReturnValue({ userId: 4, email: 'x@x.com' });

      const { req, res, next } = makeContext('BeArEr valid.token');
      authenticateToken(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
    });

    test('RNF-02 | llama a jwt.verify con algoritmo HS256 explícito', () => {
      jwt.verify.mockReturnValue({ userId: 1, email: 'x@x.com' });

      const { req, res, next } = makeContext('Bearer some.token');
      authenticateToken(req, res, next);

      const [,, options] = jwt.verify.mock.calls[0];
      expect(options.algorithms).toContain('HS256');
    });

  });

  describe('❌ HTTP 401 — No autenticado', () => {

    test('T-10 | sin header Authorization → 401 + código TOKEN_MISSING', () => {
      const { req, res, next } = makeContext(undefined);
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_MISSING' }) })
      );
      expect(next).not.toHaveBeenCalled();
    });

    test('T-10 | sin header → la respuesta tiene success: false', () => {
      const { req, res, next } = makeContext(undefined);
      authenticateToken(req, res, next);

      expect(res.json.mock.calls[0][0].success).toBe(false);
    });

    test('EC-06 | "Bearer " sin token (espacio vacío) → 401 TOKEN_MISSING', () => {
      const { req, res, next } = makeContext('Bearer ');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_MISSING' }) })
      );
    });

    test('formato "Token abc" (esquema incorrecto) → 401 TOKEN_MALFORMED', () => {
      const { req, res, next } = makeContext('Token sometoken');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_MALFORMED' }) })
      );
      expect(next).not.toHaveBeenCalled();
    });

    test('header con una sola palabra sin espacio → 401 TOKEN_MALFORMED', () => {
      const { req, res, next } = makeContext('singleword');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_MALFORMED' }) })
      );
    });

    test('T-11b | firma inválida (JsonWebTokenError) → 401 TOKEN_INVALID', () => {
      const err = Object.assign(new Error('invalid signature'), { name: 'JsonWebTokenError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer bad.token.here');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_INVALID' }) })
      );
      expect(next).not.toHaveBeenCalled();
    });

    test('EC-08 | token firmado con secreto diferente → 401 TOKEN_INVALID', () => {
      const err = Object.assign(new Error('invalid signature'), { name: 'JsonWebTokenError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer token.from.another.server');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_INVALID' }) })
      );
    });

    test('token malformado (NotBeforeError) → 401 TOKEN_INVALID', () => {
      const err = Object.assign(new Error('jwt not active'), { name: 'NotBeforeError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer notyet.active.token');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_INVALID' }) })
      );
    });

  });

  describe('❌ HTTP 403 — Token expirado', () => {

    test('T-11a | TokenExpiredError → 403 + código TOKEN_EXPIRED (RF-04)', () => {
      const err = Object.assign(new Error('jwt expired'), { name: 'TokenExpiredError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer expired.jwt.token');
      authenticateToken(req, res, next);

      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ error: expect.objectContaining({ code: 'TOKEN_EXPIRED' }) })
      );
      expect(next).not.toHaveBeenCalled();
    });

    test('token expirado → respuesta tiene success: false', () => {
      const err = Object.assign(new Error('jwt expired'), { name: 'TokenExpiredError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer expired.token');
      authenticateToken(req, res, next);

      expect(res.json.mock.calls[0][0].success).toBe(false);
    });

    test('IC-01 | token expirado → 403, NO 401 (distinción semántica RF-04)', () => {
      const err = Object.assign(new Error('jwt expired'), { name: 'TokenExpiredError' });
      jwt.verify.mockImplementation(() => { throw err; });

      const { req, res, next } = makeContext('Bearer expired.token');
      authenticateToken(req, res, next);

      // El SPEC distingue explícitamente: expirado=403, inválido=401
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.status).not.toHaveBeenCalledWith(401);
    });

  });

  describe('🔒 Invariantes de seguridad', () => {

    test('todas las respuestas de error tienen success: false', () => {
      const cases = [
        undefined,           // sin header
        'Bearer ',           // sin token
        'Token abc',         // esquema incorrecto
      ];

      for (const header of cases) {
        const { req, res, next } = makeContext(header);
        authenticateToken(req, res, next);
        const body = res.json.mock.calls[0][0];
        expect(body.success).toBe(false);
        jest.clearAllMocks();
      }
    });

    test('todas las respuestas de error siguen el esquema { success, error: { code, message } }', () => {
      const { req, res, next } = makeContext(undefined);
      authenticateToken(req, res, next);

      const body = res.json.mock.calls[0][0];
      expect(body).toHaveProperty('success', false);
      expect(body).toHaveProperty('error');
      expect(body.error).toHaveProperty('code');
      expect(body.error).toHaveProperty('message');
    });

    test('next() nunca se llama junto con res.json (respuestas mutuamente excluyentes)', () => {
      // Caso error
      const { req, res, next } = makeContext(undefined);
      authenticateToken(req, res, next);

      const nextCalled = next.mock.calls.length > 0;
      const resCalled  = res.json.mock.calls.length > 0;
      expect(nextCalled && resCalled).toBe(false);
    });

  });

});
