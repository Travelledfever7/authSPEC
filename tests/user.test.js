'use strict';

/**
 * Tests de integración para el endpoint de perfil de usuario.
 * Cubre casos T-09 a T-12 del SPEC (Sección 12.2).
 */

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_secret_key_for_jest_minimum_length_ok';
process.env.JWT_EXPIRES_IN = '1h';

const request = require('supertest');
const jwt = require('jsonwebtoken');
const sequelize = require('../src/config/db');
require('../src/models/user.model');
const { app } = require('../src/app');

let validToken;
const TEST_USER = {
  name: 'María García',
  email: 'maria@example.com',
  password: 'MyPassword99',
};

beforeAll(async () => {
  await sequelize.sync({ force: true });

  // Registrar y hacer login para obtener un token válido
  await request(app).post('/api/auth/register').send(TEST_USER);
  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ email: TEST_USER.email, password: TEST_USER.password });

  validToken = loginRes.body.token;
});

afterAll(async () => {
  await sequelize.close();
});

// ─── RF-03: Perfil protegido ───────────────────────────────────────────────

describe('GET /api/user/profile', () => {
  // T-09: Acceso con token válido
  test('T-09 | Token válido → HTTP 200 + datos del perfil sin password', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Bearer ${validToken}`);

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);

    const { data } = res.body;
    expect(data).toHaveProperty('id');
    expect(data).toHaveProperty('name', TEST_USER.name);
    expect(data).toHaveProperty('email', TEST_USER.email.toLowerCase());
    expect(data).toHaveProperty('createdAt');

    // T-12: password_hash no debe aparecer
    expect(data).not.toHaveProperty('password_hash');
    expect(data).not.toHaveProperty('password');
  });

  // T-10: Acceso sin token
  test('T-10 | Sin header Authorization → HTTP 401 + TOKEN_MISSING', async () => {
    const res = await request(app).get('/api/user/profile');

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('TOKEN_MISSING');
  });

  // T-11a: Token expirado → HTTP 403
  test('T-11a | Token expirado → HTTP 403 + TOKEN_EXPIRED', async () => {
    // Crear un token con expiración inmediata
    const expiredToken = jwt.sign(
      { userId: 1, email: TEST_USER.email },
      process.env.JWT_SECRET,
      { expiresIn: -1 } // ya expirado
    );

    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Bearer ${expiredToken}`);

    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('TOKEN_EXPIRED');
  });

  // T-11b: Token malformado → HTTP 401
  test('T-11b | Token malformado → HTTP 401 + TOKEN_INVALID', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', 'Bearer this.is.not.a.valid.jwt');

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('TOKEN_INVALID');
  });

  // Edge Case EC-05: Header Authorization case-insensitive en el esquema
  test('EC-05 | Header "bearer" en minúsculas → HTTP 200', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `bearer ${validToken}`);

    expect(res.status).toBe(200);
  });

  // Edge Case EC-06: Token vacío después de Bearer
  test('EC-06 | "Bearer " sin token → HTTP 401 + TOKEN_MISSING', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', 'Bearer ');

    expect(res.status).toBe(401);
  });

  // Edge Case EC-08: Token firmado con secreto diferente (manipulado)
  test('EC-08 | Token con secreto diferente → HTTP 401 + TOKEN_INVALID', async () => {
    const fakeToken = jwt.sign(
      { userId: 1, email: TEST_USER.email },
      'completely_different_secret'
    );

    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Bearer ${fakeToken}`);

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('TOKEN_INVALID');
  });

  // T-12: password_hash ausente en TODAS las respuestas (verificación adicional)
  test('T-12 | password_hash nunca aparece en respuesta de perfil', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Bearer ${validToken}`);

    const bodyStr = JSON.stringify(res.body);
    expect(bodyStr).not.toContain('password_hash');
    expect(bodyStr).not.toContain('password');
  });
});

// ─── RF-04: Middleware ─────────────────────────────────────────────────────

describe('Auth Middleware', () => {
  test('Formato de Authorization incorrecto → HTTP 401 + TOKEN_MALFORMED', async () => {
    const res = await request(app)
      .get('/api/user/profile')
      .set('Authorization', `Token ${validToken}`); // "Token" en vez de "Bearer"

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('TOKEN_MALFORMED');
  });
});
