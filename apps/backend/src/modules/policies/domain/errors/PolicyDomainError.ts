import { AppError } from '@shared/errors/AppError';

export class PolicyDomainError extends AppError {
  constructor(code: string, message: string, statusCode = 400) {
    super({ code, message, statusCode, isOperational: true });
  }
}

export class PolicyNotFoundError extends PolicyDomainError {
  constructor(policyId: string) {
    super('POLICY_NOT_FOUND', `Policy '${policyId}' was not found.`, 404);
  }
}
