import type { PolicyVersion } from '../entities/PolicyVersion.entity';
import { type PolicyAssignment, TargetType } from '../entities/PolicyAssignment.entity';

export interface ApplicablePolicy {
  assignment: PolicyAssignment;
  version: PolicyVersion;
}

const FORBIDDEN_MERGE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class PolicyCompilerService {
  private readonly targetTypeOrder: Record<TargetType, number> = {
    [TargetType.GLOBAL]: 1,
    [TargetType.ORG]: 2,
    [TargetType.SITE]: 3,
    [TargetType.GROUP]: 4,
    [TargetType.USER]: 5,
    [TargetType.DEVICE]: 6,
  };

  /**
   * Compiles an effective policy given a list of applicable policies.
   * Policies are sorted by hierarchy and priority before merging.
   * Target order: GLOBAL -> ORG -> GROUP -> USER -> DEVICE (highest priority overrides lower).
   * For horizontal conflicts (same target type), higher priority integer wins.
   */
  public compile(applicablePolicies: ApplicablePolicy[]): Record<string, unknown> {
    const sorted = [...applicablePolicies].sort((a, b) => {
      const typeOrderA = this.targetTypeOrder[a.assignment.targetType];
      const typeOrderB = this.targetTypeOrder[b.assignment.targetType];

      if (typeOrderA !== typeOrderB) {
        return typeOrderA - typeOrderB;
      }

      return a.assignment.priority - b.assignment.priority;
    });

    let mergedPayload: Record<string, unknown> = {};

    for (const policy of sorted) {
      mergedPayload = this.deepMerge(mergedPayload, policy.version.payload);
    }

    return mergedPayload;
  }

  private deepMerge(
    target: Record<string, unknown>,
    source: Record<string, unknown>,
  ): Record<string, unknown> {
    const output: Record<string, unknown> = { ...target };
    if (this.isPlainObject(target) && this.isPlainObject(source)) {
      for (const key of Object.keys(source)) {
        if (FORBIDDEN_MERGE_KEYS.has(key) || !Object.prototype.hasOwnProperty.call(source, key)) {
          continue;
        }
        const sourceVal = source[key];
        const targetVal = output[key];
        if (this.isPlainObject(sourceVal)) {
          if (
            !Object.prototype.hasOwnProperty.call(output, key) ||
            !this.isPlainObject(targetVal)
          ) {
            output[key] = this.deepMerge({}, sourceVal);
          } else {
            output[key] = this.deepMerge(targetVal, sourceVal);
          }
        } else {
          output[key] = sourceVal;
        }
      }
    }
    return output;
  }

  private isPlainObject(item: unknown): item is Record<string, unknown> {
    return item !== null && typeof item === 'object' && !Array.isArray(item);
  }
}
