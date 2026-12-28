import { beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { assertSafeTestDatabaseUrl } from '../helpers/test-db-guard';
import { createApp } from '../../src/app';

let app: FastifyInstance;

export function getApp(): FastifyInstance {
  return app;
}

beforeAll(async () => {
  process.env['DATABASE_URL'] = assertSafeTestDatabaseUrl();
  app = await createApp();
  await app.ready();
});

afterAll(async () => {
  await app.close();
});
