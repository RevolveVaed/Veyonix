export interface PolicyVersion {
  id: string;
  policyId: string;
  versionNumber: number;
  payload: Record<string, unknown>;
  createdAt: Date;
  createdBy: string;
}
