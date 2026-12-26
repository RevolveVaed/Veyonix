import * as fs from 'fs/promises';
import * as path from 'path';

import { StorageProvider } from './storage.interface';
import { env } from '@config/index';
import { ForbiddenError } from '@shared/errors/DomainError';

export class LocalStorageAdapter implements StorageProvider {
  private readonly basePath: string;

  constructor(basePathOverride?: string) {
    const resolvedBase =
      typeof basePathOverride === 'string' && basePathOverride.trim().length > 0
        ? basePathOverride
        : env.STORAGE_LOCAL_PATH;
    this.basePath = path.resolve(resolvedBase);
  }

  /**
   * T0K-BE-017: Strictly contains resolved storage paths inside `basePath`,
   * blocking null-byte injection, absolute path escapes, and `../` traversal.
   */
  private resolveSafePath(key: string): string {
    if (!key || typeof key !== 'string' || key.includes('\0')) {
      throw new ForbiddenError('Invalid storage artifact key.');
    }
    const normalizedKey = key.replace(/\\/g, '/');
    if (normalizedKey.startsWith('/') || path.isAbsolute(key)) {
      throw new ForbiddenError('Absolute storage keys are not permitted.');
    }
    const resolved = path.resolve(this.basePath, normalizedKey);
    const basePrefix = this.basePath.endsWith(path.sep)
      ? this.basePath
      : `${this.basePath}${path.sep}`;
    if (!resolved.startsWith(basePrefix)) {
      throw new ForbiddenError('Storage key escapes configured local storage boundary.');
    }
    return resolved;
  }

  async upload(key: string, data: Buffer, _contentType: string): Promise<string> {
    const fullPath = this.resolveSafePath(key);
    const dir = path.dirname(fullPath);

    // Ensure parent directory exists
    await fs.mkdir(dir, { recursive: true });
    await fs.writeFile(fullPath, data, { mode: 0o600 });

    return `file://${fullPath}`;
  }

  async download(key: string): Promise<Buffer> {
    const fullPath = this.resolveSafePath(key);
    return fs.readFile(fullPath);
  }

  async delete(key: string): Promise<void> {
    const fullPath = this.resolveSafePath(key);
    try {
      await fs.unlink(fullPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }
  }

  async getSignedUrl(key: string, _ttlSeconds: number): Promise<string> {
    // Local storage returns direct file URI protocol representation
    const fullPath = this.resolveSafePath(key);
    return `file://${fullPath}`;
  }
}
