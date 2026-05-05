# Auth Microservice

Microservicio REST de autenticación de usuarios implementado según el SPEC v1.0.0.

## Stack

- **Runtime:** Node.js 20 LTS
- **Framework:** Express.js
- **Auth:** jsonwebtoken (JWT HS256)
- **Hash:** bcryptjs (10 salt rounds)
- **ORM/BD:** Sequelize + SQLite
- **Validación:** express-validator
- **Testing:** Jest + Supertest

## Instalación

```bash
npm install
cp .env.example .env
# Editar .env con tus valores (especialmente JWT_SECRET)
```

## Ejecución

```bash
npm start       # Producción
npm run dev     # Desarrollo con nodemon
```

## Testing

```bash
npm test               # Ejecutar tests
npm run test:coverage  # Tests con reporte de cobertura
```

## Endpoints

| Método | Ruta                  | Auth | Descripción              |
|--------|-----------------------|------|--------------------------|
| POST   | /api/auth/register    | ❌   | Registrar usuario        |
| POST   | /api/auth/login       | ❌   | Iniciar sesión → JWT     |
| GET    | /api/user/profile     | ✅   | Consultar perfil         |
| GET    | /health               | ❌   | Health check             |

## Formato de errores

```json
{
  "success": false,
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "Invalid email or password"
  }
}
```

## Variables de entorno

| Variable       | Descripción                        | Ejemplo                  |
|----------------|------------------------------------|--------------------------|
| PORT           | Puerto del servidor                | 3000                     |
| NODE_ENV       | Entorno (development/test/prod)    | development              |
| JWT_SECRET     | Clave de firma JWT (min 32 chars)  | mi_clave_super_secreta!  |
| JWT_EXPIRES_IN | Duración del token                 | 1h                       |
| DB_DIALECT     | Motor de BD                        | sqlite                   |
| DB_STORAGE     | Ruta del archivo SQLite            | ./database.sqlite        |
