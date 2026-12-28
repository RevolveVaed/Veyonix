/**
 * Veyonix Backend — Swagger / OpenAPI Configuration
 */
import type { FastifyDynamicSwaggerOptions } from '@fastify/swagger';
import { env, getErrorDocsBaseUrl } from './index';
import { securityConfig } from './security';

const errorDocsBaseUrl = getErrorDocsBaseUrl();

export const swaggerConfig: FastifyDynamicSwaggerOptions = {
  openapi: {
    openapi: '3.1.0',
    info: {
      title: `${env.APP_NAME} API`,
      description: `
## ${env.APP_NAME} — Endpoint Management & Zero-Trust Policy Enforcement API

This API powers the ${env.APP_NAME} control plane for managing organizations, devices, policies, telemetry, and commands.

### Authentication
All API endpoints (except \`/health/*\`, \`/api/v1/auth/*\`, and \`/api/v1/agent/enroll|auth\`) require a valid JWT Bearer token.

\`\`\`
Authorization: Bearer <access_token>
\`\`\`

### Rate Limiting
- **Global**: ${securityConfig.rateLimit.global.max} requests / ${Math.round(securityConfig.rateLimit.global.timeWindow / 1000)}s per IP
- **Auth endpoints**: ${securityConfig.rateLimit.auth.max} requests / ${Math.round(securityConfig.rateLimit.auth.timeWindow / 1000)}s per IP
- **Agent enrollment/auth**: ${securityConfig.rateLimit.agentEnroll.max} requests / ${Math.round(securityConfig.rateLimit.agentEnroll.timeWindow / 1000)}s per IP

### Error Format (RFC 7807)
All errors follow the Problem Details format:
\`\`\`json
{
  "type": "${errorDocsBaseUrl}/not-found",
  "title": "Not Found",
  "status": 404,
  "detail": "Device with id xyz was not found",
  "instance": "/api/v1/devices/xyz",
  "requestId": "01906..."
}
\`\`\`
      `.trim(),
      version: env.APP_VERSION,
      contact: {
        name: env.APP_CONTACT_NAME,
        email: env.APP_CONTACT_EMAIL,
      },
      license: {
        name: env.APP_LICENSE_NAME,
        url: env.APP_LICENSE_URL ?? env.APP_BASE_URL,
      },
    },
    servers: [
      {
        url: env.APP_BASE_URL,
        description: env.NODE_ENV === 'production' ? 'Production' : 'Development',
      },
    ],
    components: {
      securitySchemes: {
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
        },
        AgentAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'Short-lived device agent JWT obtained from POST /api/v1/agent/auth',
        },
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
        },
      },
    },
    security: [{ BearerAuth: [] }],
    tags: [
      { name: 'Health', description: 'Health & readiness probes' },
      { name: 'System', description: 'System information and metrics' },
      { name: 'Auth', description: 'Authentication & token management' },
      { name: 'Users', description: 'User management' },
      { name: 'Organizations', description: 'Organization management' },
      { name: 'Devices', description: 'Device enrollment and management' },
      { name: 'Policies', description: 'Policy engine' },
      { name: 'Agent', description: 'AI agent & conversations' },
      { name: 'Analytics', description: 'Usage analytics & reports' },
      { name: 'Notifications', description: 'Notification management' },
    ],
  },
};
