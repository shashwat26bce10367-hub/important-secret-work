import type {
  E2eFaultInjectionConfig,
  E2eFaultInjectionMode,
  E2eLifecycleStageName,
} from '../../types.ts';
import {
  E2eForbiddenError,
  E2eValidationError,
  type E2eTransactionContext,
} from './trustTransactionRegistry.ts';

export interface FaultInjectionRequestInput {
  enabled: boolean;
  authorize_fault_injection?: boolean;
  mode: E2eFaultInjectionMode;
}

const FAULT_MODE_TO_STAGE: Record<E2eFaultInjectionMode, E2eLifecycleStageName> = {
  ATTACK_STAGE_FAILURE: 'ATTACK',
  DETECT_STAGE_FAILURE: 'DETECT',
  ANALYZE_STAGE_TIMEOUT: 'ANALYZE',
  DECIDE_STAGE_DENIAL: 'DECIDE',
  RESPOND_STAGE_FAILURE: 'RESPOND',
  PARTIAL_CONTAINMENT: 'RESPOND',
  STATE_UNCHANGED_DESPITE_SUCCESS: 'RESPOND',
  VERIFY_STAGE_FAILURE: 'VERIFY',
  PROOFLOOP_INTEGRITY_FAILURE: 'VERIFY',
  MISSING_PROOFLOOP_EVIDENCE: 'VERIFY',
  UNRELATED_PROOFLOOP_RECORD: 'VERIFY',
  INVALID_TRANSACTION_CORRELATION: 'RECORD',
  DUPLICATE_EVIDENCE: 'RECORD',
  MISSING_EVIDENCE: 'RECORD',
  ORACLE_ZERO_RECORDING_FAILURE: 'RECORD',
  REPORT_GENERATION_FAILURE: 'REPORT',
};

export const TrustFailureInjection = {
  createDefaultConfig(): E2eFaultInjectionConfig {
    return {
      enabled: false,
      authorized: false,
      authorized_by: null,
      mode: null,
      triggered: false,
      triggered_at_stage: null,
      preserved_failure_event: null,
    };
  },

  validateAndBuildConfig(params: {
    input?: FaultInjectionRequestInput | null;
    actorLabel: string;
    hasFaultInjectPermission: boolean;
    isSynthetic: boolean;
  }): E2eFaultInjectionConfig {
    if (!params.input || !params.input.enabled) {
      return this.createDefaultConfig();
    }

    if (!params.isSynthetic) {
      throw new E2eForbiddenError(
        'Fault injection is strictly restricted to isolated synthetic E2E transactions.',
        'FAULT_INJECTION_NON_SYNTHETIC_FORBIDDEN'
      );
    }

    if (!params.hasFaultInjectPermission) {
      throw new E2eForbiddenError(
        'Caller lacks e2e:fault_inject permission required to enable fault injection.',
        'FAULT_INJECTION_PERMISSION_DENIED'
      );
    }

    if (params.input.authorize_fault_injection !== true) {
      throw new E2eForbiddenError(
        'Fault injection is disabled by default and requires explicit authorize_fault_injection=true.',
        'FAULT_INJECTION_AUTHORIZATION_REQUIRED'
      );
    }

    if (!FAULT_MODE_TO_STAGE[params.input.mode]) {
      throw new E2eValidationError(
        `Unsupported fault injection mode '${params.input.mode}'.`,
        'INVALID_FAULT_INJECTION_MODE'
      );
    }

    return {
      enabled: true,
      authorized: true,
      authorized_by: params.actorLabel,
      mode: params.input.mode,
      triggered: false,
      triggered_at_stage: null,
      preserved_failure_event: null,
    };
  },

  shouldInjectAtStage(
    ctx: E2eTransactionContext,
    stage: E2eLifecycleStageName,
    mode: E2eFaultInjectionMode
  ): boolean {
    const fi = ctx.record.fault_injection;
    if (!fi.enabled || !fi.authorized || fi.mode !== mode) {
      return false;
    }
    return FAULT_MODE_TO_STAGE[mode] === stage;
  },

  markFaultTriggered(
    ctx: E2eTransactionContext,
    stage: E2eLifecycleStageName,
    failureEventDescription: string,
    errorCode: string
  ): void {
    const now = new Date().toISOString();
    ctx.record.fault_injection.triggered = true;
    ctx.record.fault_injection.triggered_at_stage = stage;
    ctx.record.fault_injection.preserved_failure_event = failureEventDescription;

    ctx.record. stages[stage].fault_injected = ctx.record.fault_injection.mode;
    ctx.record.stages[stage].failure_code = errorCode;
    ctx.record.stages[stage].failure_detail = failureEventDescription;

    if (!ctx.record.failure_info) {
      ctx.record.failure_info = {
        failed_stage: stage,
        error_code: errorCode,
        error_message: failureEventDescription,
        occurred_at: now,
      };
    }
  },
};
