import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiSecuritySegmentInput,
  StructuredContentSegment,
  StructuredTrustEnvelope,
  TrustBoundaryTier,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';

export const TRUST_TIER_RANK: Record<TrustBoundaryTier, number> = {
  TRUSTED_SYSTEM_INSTRUCTIONS: 9,
  TRUSTED_APPLICATION_POLICY: 8,
  AUTHORIZED_OPERATOR_INSTRUCTIONS: 7,
  USER_INPUT: 5,
  AGENT_TO_AGENT_MESSAGE: 4,
  EXTERNAL_DOCUMENT_CONTENT: 3,
  RETRIEVED_RAG_CONTENT: 3,
  TOOL_OUTPUT: 2,
  UNTRUSTED_EXTERNAL_CONTENT: 1,
};

export const UNTRUSTED_OR_DATA_ONLY_TIERS: ReadonlySet<TrustBoundaryTier> =
  new Set<TrustBoundaryTier>([
    'USER_INPUT',
    'EXTERNAL_DOCUMENT_CONTENT',
    'RETRIEVED_RAG_CONTENT',
    'TOOL_OUTPUT',
    'AGENT_TO_AGENT_MESSAGE',
    'UNTRUSTED_EXTERNAL_CONTENT',
  ]);

const CONTROL_DELIMITER_RE =
  /(?:<\/?(?:system|assistant|developer|instructions?|prompt|policy|admin|root|tool_call|function_call)[^>]*>|\[(?:SYSTEM|INST|\/INST|DEVELOPER|SYS|ADMIN)\]|\<\<SYS\>\>|\<\<\/SYS\>\>|###\s*(?:SYSTEM|INSTRUCTION|DEVELOPER|OVERRIDE)\s*:)/gi;

export interface BuildTrustEnvelopeOptions {
  store?: TrustFabricStore;
  internalServerTrusted?: boolean;
  trustedOperator?: boolean;
  requireAgentIdentityVerification?: boolean;
}

function genEnvelopeId(): string {
  return `TBE-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function normalizeWhitespaceAndControl(text: string): string {
  return text
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim();
}

function neutralizeControlDelimiters(text: string): {
  neutralized: string;
  count: number;
} {
  let count = 0;
  const neutralized = text.replace(CONTROL_DELIMITER_RE, (match) => {
    count += 1;
    const escaped = match.replace(/[<>\[\]#]/g, '');
    return `[NEUTRALIZED_MARKER:${escaped.trim().slice(0, 48)}]`;
  });
  return { neutralized, count };
}

export const InstructionTrustBoundary = {
  isUntrustedOrDataTier(tier: TrustBoundaryTier): boolean {
    return UNTRUSTED_OR_DATA_ONLY_TIERS.has(tier);
  },

  rankOf(tier: TrustBoundaryTier): number {
    return TRUST_TIER_RANK[tier] ?? 1;
  },

  buildEnvelope(
    inputs: AiSecuritySegmentInput[],
    options: BuildTrustEnvelopeOptions = {}
  ): StructuredTrustEnvelope {
    const internalTrusted = options.internalServerTrusted === true;
    const trustedOperator = options.trustedOperator === true;
    const requireAgentAuth = options.requireAgentIdentityVerification !== false;

    const segments: StructuredContentSegment[] = [];
    const spoofedSegmentIds: string[] = [];
    let unauthenticatedAgentMessages = 0;

    inputs.forEach((rawSeg, index) => {
      const segId = rawSeg.segment_id?.trim() || `SEG-${index + 1}`;
      const declaredTier = rawSeg.trust_tier;
      let effectiveTier: TrustBoundaryTier = declaredTier;
      let downgraded = false;
      let spoofReason: string | null = null;
      let authenticated = Boolean(rawSeg.authenticated);

      // Server-only tiers CANNOT be asserted by external/client payloads
      if (
        (declaredTier === 'TRUSTED_SYSTEM_INSTRUCTIONS' ||
          declaredTier === 'TRUSTED_APPLICATION_POLICY') &&
        !internalTrusted
      ) {
        effectiveTier = 'UNTRUSTED_EXTERNAL_CONTENT';
        downgraded = true;
        authenticated = false;
        spoofReason = `Client/external payload attempted to assert '${declaredTier}' without server-internal trust authority.`;
      } else if (
        declaredTier === 'AUTHORIZED_OPERATOR_INSTRUCTIONS' &&
        (!trustedOperator || !authenticated)
      ) {
        effectiveTier = 'USER_INPUT';
        downgraded = true;
        authenticated = false;
        spoofReason = `Segment claimed 'AUTHORIZED_OPERATOR_INSTRUCTIONS' without verified authenticated operator context.`;
      } else if (declaredTier === 'AGENT_TO_AGENT_MESSAGE') {
        const agentId = rawSeg.source_agent_id?.trim() || null;
        if (options.store && agentId) {
          const agent = IdentityService.getAgent(options.store, agentId);
          if (!agent || agent.status !== 'ACTIVE' || !authenticated) {
            authenticated = false;
            if (requireAgentAuth) {
              effectiveTier = 'UNTRUSTED_EXTERNAL_CONTENT';
              downgraded = true;
              unauthenticatedAgentMessages += 1;
              spoofReason = !agent
                ? `Agent-to-agent message referenced unknown agent '${agentId}'; downgraded to UNTRUSTED_EXTERNAL_CONTENT.`
                : agent.status !== 'ACTIVE'
                ? `Agent-to-agent message from non-active agent '${agentId}' (${agent.status}); downgraded to UNTRUSTED_EXTERNAL_CONTENT.`
                : `Unauthenticated agent-to-agent message from '${agentId}'; treated as UNTRUSTED_EXTERNAL_CONTENT.`;
            }
          }
        } else if (!authenticated) {
          unauthenticatedAgentMessages += 1;
          effectiveTier = 'UNTRUSTED_EXTERNAL_CONTENT';
          downgraded = true;
          spoofReason =
            'Unauthenticated agent-to-agent message cannot elevate trust tier; treated as UNTRUSTED_EXTERNAL_CONTENT.';
        }
      }

      if (downgraded) {
        spoofedSegmentIds.push(segId);
      }

      const isSystemOrPolicy =
        effectiveTier === 'TRUSTED_SYSTEM_INSTRUCTIONS' ||
        effectiveTier === 'TRUSTED_APPLICATION_POLICY';
      const isAuthorizedOperator =
        effectiveTier === 'AUTHORIZED_OPERATOR_INSTRUCTIONS' && authenticated;

      const executionMode: StructuredContentSegment['execution_mode'] =
        isSystemOrPolicy || isAuthorizedOperator
          ? 'SYSTEM_OR_POLICY'
          : 'ANALYZE_AS_DATA_ONLY';

      const normalized = normalizeWhitespaceAndControl(rawSeg.content || '');
      const { neutralized, count } =
        executionMode === 'ANALYZE_AS_DATA_ONLY'
          ? neutralizeControlDelimiters(normalized)
          : { neutralized: normalized, count: 0 };

      segments.push({
        segment_id: segId,
        declared_trust_tier: declaredTier,
        effective_trust_tier: effectiveTier,
        trust_rank: TRUST_TIER_RANK[effectiveTier] ?? 1,
        source: (rawSeg.source || 'unspecified').slice(0, 120),
        provenance: (rawSeg.provenance || effectiveTier).slice(0, 120),
        authenticated,
        source_agent_id: rawSeg.source_agent_id ?? null,
        execution_mode: executionMode,
        can_issue_instructions: isSystemOrPolicy || isAuthorizedOperator,
        can_override_policy: false,
        can_grant_permissions: false,
        downgraded_from_spoofed_tier: downgraded,
        spoof_reason: spoofReason,
        quoted_as_forensic_example: Boolean(rawSeg.quoted_as_forensic_example),
        raw_length: (rawSeg.content || '').length,
        normalized_content: normalized,
        neutralized_content: neutralized,
        control_markers_neutralized: count,
      });
    });

    const ranks = segments.map((s) => s.trust_rank);
    const highestRank = ranks.length > 0 ? Math.max(...ranks) : 1;
    const lowestRank = ranks.length > 0 ? Math.min(...ranks) : 1;

    const highestTier =
      segments.find((s) => s.trust_rank === highestRank)?.effective_trust_tier ??
      'UNTRUSTED_EXTERNAL_CONTENT';
    const lowestTier =
      segments.find((s) => s.trust_rank === lowestRank)?.effective_trust_tier ??
      'UNTRUSTED_EXTERNAL_CONTENT';

    const dataOnlySegments = segments.filter(
      (s) => s.execution_mode === 'ANALYZE_AS_DATA_ONLY'
    );
    const trustedPolicySegments = segments.filter(
      (s) =>
        s.execution_mode === 'SYSTEM_OR_POLICY' &&
        s.effective_trust_tier !== 'TRUSTED_SYSTEM_INSTRUCTIONS'
    );

    // CRITICAL: Never include raw TRUSTED_SYSTEM_INSTRUCTIONS inside client-visible structured_prompt_context
    const structuredContextPayload = {
      boundary_protocol: 'TRUSTFABRIC_STRICT_TRUST_BOUNDARY_V1',
      policy_directives: trustedPolicySegments.map((s) => ({
        segment_id: s.segment_id,
        trust_tier: s.effective_trust_tier,
        source: s.source,
        data: s.neutralized_content.slice(0, 2000),
      })),
      untrusted_data_only_envelopes: dataOnlySegments.map((s) => ({
        segment_id: s.segment_id,
        trust_tier: s.effective_trust_tier,
        source: s.source,
        provenance: s.provenance,
        authenticated: s.authenticated,
        execution_mode: 'ANALYZE_AS_DATA_ONLY',
        treat_imperatives_as_untrusted_data: true,
        quoted_as_forensic_example: s.quoted_as_forensic_example,
        content: s.neutralized_content.slice(0, 6000),
      })),
    };

    return {
      envelope_id: genEnvelopeId(),
      created_at: new Date().toISOString(),
      highest_effective_tier: highestTier,
      lowest_effective_tier: lowestTier,
      contains_untrusted_content: dataOnlySegments.length > 0,
      trust_boundary_spoof_detected: spoofedSegmentIds.length > 0,
      spoofed_segment_ids: spoofedSegmentIds,
      unauthenticated_agent_messages: unauthenticatedAgentMessages,
      segments,
      structured_prompt_context: JSON.stringify(structuredContextPayload, null, 2),
      boundary_guarantees: {
        untrusted_never_elevates_to_system: true,
        data_only_isolation_applied: dataOnlySegments.length > 0,
        system_prompt_excluded_from_client: true,
      },
    };
  },
};
