import type { RefreshTokenEntity } from '../entities/RefreshToken.entity';

export interface IRefreshTokenRepository {
  create(token: RefreshTokenEntity): Promise<RefreshTokenEntity>;
  findByTokenHash(hash: string): Promise<RefreshTokenEntity | null>;
  findByFamilyId(familyId: string): Promise<RefreshTokenEntity[]>;
  markUsed(id: string): Promise<void>;
  consumeIfUnused?(id: string): Promise<boolean>;
  revoke(id: string): Promise<void>;
  revokeFamily(familyId: string): Promise<void>;
  revokeAllForUser?(userId: string): Promise<void>;
}
