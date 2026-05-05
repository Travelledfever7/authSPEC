'use strict';

/**
 * Tests de integración para endpoints de autenticación.
 * Cubre todos los casos de prueba T-01 a T-08 del SPEC (Sección 12.2).
 * Usa SQLite en memoria (:memory:) para aislamiento total entre ejecuciones.
 */

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test_secret_key_for_jest_minimum_length_ok';
process.env.JWT_EXPIRES_IN = '1h';

const request = require('supertest');
const sequelize = require('../src/config/db');
require('../src/models/user.model');
const { app } = require('../src/app');

beforeAll(async () => {
  await sequelize.sync({ force: true });
});

afterAll(async () => {
  await sequelize.close();
});

// ─── RF-01: Registro ───────────────────────────────────────────────────────

describe('POST /api/auth/register', () => {
  const BASE_USER = {
    name: 'Juan Pérez',
    email: 'juan@example.com',
    password: 'SecurePass123',
  };

  // T-01: Registro exitoso
  test('T-01 | Registro exitoso con datos válidos → HTTP 201 + userId', async () => {
    const res = await request(app).post('/api/auth/register').send(BASE_USER);

    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body).toHaveProperty('userId');
    expect(typeof res.body.userId).toBe('number');
    // T-12: password_hash nunca debe aparecer
    expect(res.body).not.toHaveProperty('password_hash');
    expect(res.body).not.toHaveProperty('password');
  });

  // T-02: Email ya registrado
  test('T-02 | Email duplicado → HTTP 400 + código EMAIL_ALREADY_IN_USE', async () => {
    // El usuario ya fue creado en T-01
    const res = await request(app).post('/api/auth/register').send(BASE_USER);

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(res.body.error.code).toBe('EMAIL_ALREADY_IN_USE');
  });

  // T-03: Email con formato inválido
  test('T-03 | Email inválido → HTTP 400 + VALIDATION_ERROR', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ ...BASE_USER, email: 'not-an-email' });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  // T-04: Contraseña menor a 8 caracteres
  test('T-04 | Contraseña < 8 chars → HTTP 400 + VALIDATION_ERROR', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ ...BASE_USER, email: 'otro@example.com', password: '1234567' });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  // T-05: Campo name vacío
  test('T-05 | Name vacío → HTTP 400 + VALIDATION_ERROR', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ ...BASE_USER, email: 'otro2@example.com', name: '' });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  // Edge Case EC-01: Duplicado por capitalización de email
  test('EC-01 | Email duplicado con diferente capitalización → HTTP 400', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ ...BASE_USER, email: 'JUAN@EXAMPLE.COM' });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('EMAIL_ALREADY_IN_USE');
  });

  // Edge Case EC-02: Contraseña excesivamente larga (DoS por bcrypt)
  test('EC-02 | Password > 128 chars → HTTP 400 + VALIDATION_ERROR', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ ...BASE_USER, email: 'otro3@example.com', password: 'a'.repeat(129) });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  // Edge Case EC-03: Campos ausentes en el body
  test('EC-03 | Body vacío → HTTP 400 + VALIDATION_ERROR', async () => {
    const res = await request(app).post('/api/auth/register').send({});
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });
});

// ─── RF-02: Login ──────────────────────────────────────────────────────────

describe('POST /api/auth/login', () => {
  const CREDENTIALS = { email: 'juan@example.com', password: 'SecurePass123' };

  // T-06: Login exitoso
  test('T-06 | Login exitoso → HTTP 200 + token JWT', async () => {
    const res = await request(app).post('/api/auth/login').send(CREDENTIALS);

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body).toHaveProperty('token');
    expect(res.body).toHaveProperty('expiresIn');
    expect(typeof res.body.token).toBe('string');
    // El token JWT tiene 3 partes separadas por "."
    expect(res.body.token.split('.').length).toBe(3);
  });

  // T-07: Contraseña incorrecta
  test('T-07 | Contraseña incorrecta → HTTP 401 + INVALID_CREDENTIALS', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ ...CREDENTIALS, password: 'WrongPassword!' });

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
  });

  // T-08: Email no registrado
  test('T-08 | Email no registrado → HTTP 401 + INVALID_CREDENTIALS', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'noexiste@example.com', password: 'cualquier' });

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
  });

  // SEC-03: T-07 y T-08 deben devolver el MISMO mensaje (anti-enumeración)
  test('SEC-03 | Mismo mensaje en email y password incorrectos (anti-enumeración)', async () => {
    const res1 = await request(app)
      .post('/api/auth/login')
      .send({ email: 'noexiste@example.com', password: 'any' });

    const res2 = await request(app)
      .post('/api/auth/login')
      .send({ ...CREDENTIALS, password: 'WrongPass!' });

    expect(res1.body.error.message).toBe(res2.body.error.message);
  });

  // Edge Case EC-04: Login con email en diferente capitalización
  test('EC-04 | Login con email en mayúsculas → HTTP 200', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'JUAN@EXAMPLE.COM', password: 'SecurePass123' });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('token');
  });
});
