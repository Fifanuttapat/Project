// backend/src/docs.js
import swaggerUi from 'swagger-ui-express';
import swaggerJSDoc from 'swagger-jsdoc';

function buildServers() {
  const url = process.env.API_BASE_URL?.trim() || 'http://localhost:3000';
  return [{ url }];
}

const options = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'Pet API',
      version: '1.0.0',
      description:
        'REST API สำหรับระบบเจ้าของสัตว์เลี้ยง: auth, owners, pets (CRUD) และ lookup owner code',
    },
    servers: buildServers(),
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
      },
      schemas: {
        // --- Schemas พื้นฐาน ---
        Owner: {
          type: 'object',
          properties: {
            id: { type: 'integer' },
            ownerCode: { type: 'string', pattern: '^\\d{6}$' },
            userId: { type: 'integer' },
            displayName: { type: 'string', nullable: true },
            phone: { type: 'string', nullable: true },
            bio: { type: 'string', nullable: true },
            lat: { type: 'number', nullable: true },
            lon: { type: 'number', nullable: true },
            preferences: { type: 'object', additionalProperties: true, nullable: true },
            createdAt: { type: 'string', format: 'date-time' },
            updatedAt: { type: 'string', format: 'date-time' },
          },
        },
        Pet: {
          type: 'object',
          properties: {
            id: { type: 'integer' },
            userId: { type: 'integer' },
            name: { type: 'string' },
            species: { type: 'string' },
            breed: { type: 'string', nullable: true },
            gender: { type: 'string', enum: ['MALE', 'FEMALE', 'UNKNOWN'], nullable: true },
            birthdate: { type: 'string', format: 'date-time', nullable: true },
            bio: { type: 'string', nullable: true },
            avatarUrl: { type: 'string', nullable: true },
            createdAt: { type: 'string', format: 'date-time' },
            updatedAt: { type: 'string', format: 'date-time' },
          },
        },
        ErrorResponse: {
          type: 'object',
          properties: {
            message: { type: 'string' },
            issues: { type: 'array', items: { type: 'object' }, nullable: true },
            code: { type: 'string', nullable: true },
          },
        },
        PetsList: {
          type: 'object',
          properties: {
            items: { type: 'array', items: { $ref: '#/components/schemas/Pet' } },
            nextCursor: { type: 'integer', nullable: true },
          },
        },
        LoginRequest: {
          type: 'object',
          required: ['email', 'password'],
          properties: {
            email: { type: 'string', format: 'email' },
            password: { type: 'string' },
          },
        },
        LoginResponse: {
          type: 'object',
          properties: {
            accessToken: { type: 'string' },
          },
        },
      },
    },
    // บังคับทั้งเอกสารให้ใช้ Bearer เป็นดีฟอลต์ (ยกเว้น /auth/*)
    security: [{ bearerAuth: [] }],
  },
  // จะอ่าน JSDoc จากไฟล์ routes ภายหลังได้
  apis: ['./src/**/*.routes.js'],
};

export function mountDocs(app) {
  const spec = swaggerJSDoc(options);

  // ให้ดึง raw JSON spec ได้ที่ /docs.json (มี no-cache กัน stale)
  app.get('/docs.json', (_req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(spec);
  });

  // Swagger UI
  app.use(
    '/docs',
    swaggerUi.serve,
    swaggerUi.setup(spec, {
      explorer: true,
      swaggerOptions: {
        persistAuthorization: true, // จำ Bearer token ในหน้า UI
        displayRequestDuration: true,
        docExpansion: 'none',
      },
    })
  );
}
