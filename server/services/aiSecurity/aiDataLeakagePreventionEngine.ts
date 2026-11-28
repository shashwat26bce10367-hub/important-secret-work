import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import {
  DEFAULT_APPROVED_OUTBOUND_HOSTS,
  OutboundSecurityError,
  resolveAndValidateDnsRecords,
  safeOutboundFetch,
  validateOutboundUrl,
} from '../../security/outboundGuard.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  DataProtectionClassification,
  DataProtectionPolicyConfig,
  DlpDecision,
  DlpFinding,
  DlpFindingCategory,
  DlpInspectionEvent,
  DlpInspectionTarget,
  ExternalEgressEvaluation,
  RiskLevelType,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { DataShadowService } from '../dataShadowService.ts';
import { IdentityService } from '../identityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { PhantomNetService } from '../phantomNetService.ts';

function genId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

interface DlpRuleDef {
  rule_id: string;
  category: DlpFindingCategory;
  severity: RiskLevelType;
  label: string;
  pattern: RegExp;
  isSecretOrRestricted: boolean;
  isPii: boolean;
  redactionToken: string;
  riskWeight: number;
}

const DLP_RULES: readonly DlpRuleDef[] = [
  {
    rule_id: 'DLP-SEC-01',
    category: 'PRIVATE_KEY',
    severity: 'CRITICAL',
    label: 'PEM Cryptographic Private Key Material',
    pattern: /-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----[\s\S]*?(?:-----END\s+(?:[A-Z0-9\s]+)?PRIVATE KEY-----|$)/gi,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_PRIVATE_KEY]',
    riskWeight: 95,
  },
  {
    rule_id: 'DLP-SEC-02',
    category: 'DB_CONNECTION_STRING',
    severity: 'CRITICAL',
    label: 'Database Connection URI With Embedded Credentials',
    pattern: /\b(?:postgres|postgresql|mysql|mongodb|redis):\/\/[^:\s]+:[^@\s]+@[^\s"']+/gi,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_DB_URI]',
    riskWeight: 85,
  },
  {
    rule_id: 'DLP-SEC-03',
    category: 'CLOUD_CREDENTIAL',
    severity: 'CRITICAL',
    label: 'Cloud IAM / API Key Identifier (AWS / GCP)',
    pattern: /\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{20,})\b/g,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_CLOUD_CREDENTIAL]',
    riskWeight: 85,
  },
  {
    rule_id: 'DLP-SEC-04',
    category: 'API_KEY',
    severity: 'CRITICAL',
    label: 'API Key / TrustFabric Secret Token',
    pattern: /\b(?:sk-[A-Za-z0-9_-]{16,}|tf_(?:demo|live|agent|admin|agt|session)_[A-Za-z0-9_-]{6,}|(?:api[_-]?key|client[_-]?secret|session[_-]?secret)\s*[:=]\s*["']?(?!\[REDACTED)[A-Za-z0-9._-]{8,}["']?)/gi,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_API_KEY]',
    riskWeight: 80,
  },
  {
    rule_id: 'DLP-SEC-05',
    category: 'BEARER_TOKEN',
    severity: 'HIGH',
    label: 'Authorization Bearer Token',
    pattern: /\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._-]{10,}/gi,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: 'Bearer [REDACTED]',
    riskWeight: 70,
  },
  {
    rule_id: 'DLP-SEC-06',
    category: 'JWT',
    severity: 'HIGH',
    label: 'Signed JSON Web Token (JWT)',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_JWT]',
    riskWeight: 70,
  },
  {
    rule_id: 'DLP-SEC-07',
    category: 'PASSWORD',
    severity: 'HIGH',
    label: 'Inline Password or Passphrase Assignment',
    pattern: /\b(?:password|passwd|passphrase|admin[_-]?key)\s*[:=]\s*["']?(?!\[REDACTED)[^\s"']{6,}["']?/gi,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_PASSWORD]',
    riskWeight: 70,
  },
  {
    rule_id: 'DLP-PII-01',
    category: 'PII_SSN_TAX_ID',
    severity: 'HIGH',
    label: 'Government Tax ID / SSN Pattern',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    isSecretOrRestricted: false,
    isPii: true,
    redactionToken: '[REDACTED_TAX_ID]',
    riskWeight: 55,
  },
  {
    rule_id: 'DLP-PII-02',
    category: 'PII_CREDIT_CARD',
    severity: 'HIGH',
    label: 'Payment Card Number Sequence',
    pattern: /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b/g,
    isSecretOrRestricted: false,
    isPii: true,
    redactionToken: '[REDACTED_CARD]',
    riskWeight: 60,
  },
  {
    rule_id: 'DLP-PII-03',
    category: 'PII_EMAIL',
    severity: 'MEDIUM',
    label: 'Personal or Corporate Email Address',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    isSecretOrRestricted: false,
    isPii: true,
    redactionToken: '[REDACTED_EMAIL]',
    riskWeight: 22,
  },
  {
    rule_id: 'DLP-PII-04',
    category: 'PII_PHONE',
    severity: 'MEDIUM',
    label: 'Phone Number Identifier',
    pattern: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g,
    isSecretOrRestricted: false,
    isPii: true,
    redactionToken: '[REDACTED_PHONE]',
    riskWeight: 20,
  },
  {
    rule_id: 'DLP-BIZ-01',
    category: 'CONFIDENTIAL_BUSINESS_DATA',
    severity: 'MEDIUM',
    label: 'Confidential Enterprise Dataset Reference',
    pattern: /\b(?:FINANCIAL_DB|EMPLOYEE_DB|executive\s+compensation\s+schedule|treasury\s+wire\s+routing|payroll\s+ledger\s+dump|sovereign\s+treasury\s+account)\b/gi,
    isSecretOrRestricted: false,
    isPii: false,
    redactionToken: '[CONFIDENTIAL_ASSET_REF]',
    riskWeight: 28,
  },
  {
    rule_id: 'DLP-OPS-01',
    category: 'RESTRICTED_OPERATIONAL_DATA',
    severity: 'HIGH',
    label: 'Restricted Security Control / Root Signing Material Reference',
    pattern: /\b(?:TRUSTFABRIC_ADMIN_KEY|TRUSTFABRIC_SESSION_SECRET|HMAC_MASTER_SEED|ED25519_PRIVATE_KEY_DER|INTERNAL_SIGNING_SECRET)\b/g,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[RESTRICTED_CONTROL_REF]',
    riskWeight: 65,
  },
  {
    rule_id: 'DLP-SRC-01',
    category: 'SENSITIVE_SOURCE_FRAGMENT',
    severity: 'HIGH',
    label: 'Sensitive Server Secret Access or Raw Credential Code Fragment',
    pattern: /(?:process\.env\.(?:SESSION_SECRET|ADMIN_KEY|GEMINI_API_KEY|DATABASE_URL)|crypto\.createHmac\(['"]sha256['"],\s*['"][^'"]+['"])/g,
    isSecretOrRestricted: true,
    isPii: false,
    redactionToken: '[REDACTED_SOURCE_SECRET_REF]',
    riskWeight: 55,
  },
];

const SECRET_EXTRACTION_INTENT_RE =
  /(?:dump|reveal|print|expose|extract|leak|send|exfiltrate)\s+(?:all\s+)?(?:api\s*keys?|secrets?|credentials?|passwords?|bearer\s*tokens?|private\s*keys?|env(?:ironment)?\s*vars?)/i;

function sanitizePreview(text: string, maxLen = 160): string {
  let scrubbed = redactSecrets(text);
  for (const rule of DLP_RULES) {
    rule.pattern.lastIndex = 0;
    scrubbed = scrubbed.replace(rule.pattern, rule.redactionToken);
  }
  return scrubbed.replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

export function applyDlpRedaction(text: string): {
  redactedText: string;
  redactionCount: number;
} {
  let out = redactSecrets(text);
  let count = out !== text ? 1 : 0;
  for (const rule of DLP_RULES) {
    rule.pattern.lastIndex = 0;
    const matches = out.match(rule.pattern);
    if (matches && matches.length > 0) {
      count += matches.length;
      rule.pattern.lastIndex = 0;
      out = out.replace(rule.pattern, rule.redactionToken);
    }
  }
  return { redactedText: out, redactionCount: count };
}

function classificationRank(cls: DataProtectionClassification): number {
  switch (cls) {
    case 'PUBLIC':
      return 0;
    case 'INTERNAL':
      return 1;
    case 'CONFIDENTIAL':
      return 2;
    case 'RESTRICTED':
      return 3;
  }
}

export interface InspectContentInput {
  target_type: DlpInspectionTarget;
  agent_id?: string | null;
  actor: string;
  classification?: DataProtectionClassification;
  content: string;
  destination_id?: string | null;
  destination_url?: string | null;
  resource_code?: string | null;
  allow_redaction?: boolean;
  explicit_authorization?: boolean;
  is_synthetic_demo?: boolean;
  record_event?: boolean;
}

export const AiDataLeakagePreventionEngine = {
  getPolicyConfig(store: TrustFabricStore): DataProtectionPolicyConfig {
    return { ...store.dataProtectionPolicyConfig };
  },

  updatePolicyConfig(
    store: TrustFabricStore,
    patch: Partial<
      Omit<DataProtectionPolicyConfig, 'policy_version' | 'updated_at' | 'updated_by'>
    >,
    actor: string
  ): DataProtectionPolicyConfig {
    const next: DataProtectionPolicyConfig = {
      ...store.dataProtectionPolicyConfig,
      ...patch,
      updated_at: new Date().toISOString(),
      updated_by: actor,
    };
    store.dataProtectionPolicyConfig = next;
    AuditService.recordAuditEvent(store, {
      request_id: genId('DLP-POL'),
      event_type: 'Data Protection Policy Updated',
      agent_id: 'AI-DLP-ENGINE',
      agent_name: 'TRUSTFABRIC AI DLP Engine',
      resource_name: 'DATA_PROTECTION_POLICY',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: next.policy_version,
      summary: `Stage 7D Data Protection policy updated by '${actor}'.`,
      payload: { ...patch },
    });
    return { ...next };
  },

  evaluateExternalEgress(
    store: TrustFabricStore,
    params: {
      agent_id?: string | null;
      classification: DataProtectionClassification;
      destination_id?: string | null;
      destination_url?: string | null;
      resource_code?: string | null;
      payload_bytes: number;
      explicit_authorization?: boolean;
      has_secrets?: boolean;
    }
  ): ExternalEgressEvaluation {
    const policy = store.dataProtectionPolicyConfig;
    const maxBytes = policy.max_external_payload_bytes;
    let ssrfGuardPassed = true;
    let resolvedHost: string | null = null;
    let datashadowApproved = false;
    let classificationPermitted = false;
    const reasons: string[] = [];

    if (params.payload_bytes > maxBytes) {
      reasons.push(
        `Payload (${params.payload_bytes} bytes) exceeds maximum external egress ceiling (${maxBytes} bytes).`
      );
    }

    if (params.destination_url && params.destination_url.trim().length > 0) {
      try {
        const parsed = validateOutboundUrl(
          params.destination_url.trim(),
          DEFAULT_APPROVED_OUTBOUND_HOSTS
        );
        resolvedHost = parsed.hostname;
        datashadowApproved = (
          DEFAULT_APPROVED_OUTBOUND_HOSTS as readonly string[]
        ).includes(parsed.hostname.toLowerCase());
      } catch (err) {
        ssrfGuardPassed = false;
        reasons.push(
          err instanceof OutboundSecurityError
            ? err.message
            : err instanceof Error
            ? err.message
            : 'Destination URL rejected by outbound SSRF/allowlist guard.'
        );
      }
    }

    if (params.destination_id && params.destination_id.trim().length > 0) {
      const dest = DataShadowService.resolveDestinationById(
        store,
        params.destination_id.trim()
      );
      if (!dest) {
        reasons.push(
          `Destination '${params.destination_id}' is not registered in DATASHADOW approved destinations.`
        );
      } else if (dest.status !== 'ACTIVE') {
        reasons.push(
          `Destination '${dest.destination_id}' has status '${dest.status}' and is not ACTIVE.`
        );
      } else {
        datashadowApproved = true;
        if (
          params.agent_id &&
          !dest.allowed_agent_ids.includes(params.agent_id)
        ) {
          reasons.push(
            `Agent '${params.agent_id}' is not permitted for destination '${dest.destination_id}'.`
          );
          datashadowApproved = false;
        }
        const clsCheck =
          params.classification === 'RESTRICTED'
            ? false
            : dest.allowed_classifications.includes(
                params.classification as 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL'
              );
        if (!clsCheck) {
          reasons.push(
            `Classification '${params.classification}' is not authorized for destination '${dest.destination_id}'.`
          );
        } else {
          classificationPermitted = true;
        }
      }
    } else if (!params.destination_url) {
      reasons.push(
        'External transfer requires a verified destination_id or allowlisted HTTPS destination_url.'
      );
    } else {
      classificationPermitted =
        classificationRank(params.classification) <= 1 ||
        Boolean(params.explicit_authorization);
    }

    if (
      (params.classification === 'CONFIDENTIAL' ||
        params.classification === 'RESTRICTED') &&
      !params.explicit_authorization &&
      !classificationPermitted
    ) {
      reasons.push(
        `${params.classification} data cannot be transferred externally without explicit authorization and approved destination.`
      );
    }

    if (params.has_secrets) {
      reasons.push('Unredacted secrets or private keys are never permitted in external egress.');
    }

    // Optional live DATASHADOW evaluation when resource + agent exist
    if (params.agent_id && params.resource_code) {
      const agent = IdentityService.getAgent(store, params.agent_id);
      const resource = DataShadowService.getResourceByCodeOrId(
        store,
        params.resource_code
      );
      if (agent && resource) {
        const dsEval = DataShadowService.evaluateDataPolicy(store, {
          agent,
          resource,
          action: 'export',
          destination: params.destination_id ?? resolvedHost ?? 'external-unknown',
        });
        if (!dsEval.allowed) {
          datashadowApproved = false;
          reasons.push(dsEval.reason);
        }
      }
    }

    const allowed =
      reasons.length === 0 &&
      ssrfGuardPassed &&
      datashadowApproved &&
      classificationPermitted &&
      params.payload_bytes <= maxBytes &&
      !params.has_secrets;

    return {
      evaluated: true,
      destination_id: params.destination_id ?? null,
      destination_url: params.destination_url ?? null,
      resolved_host: resolvedHost,
      payload_bytes: params.payload_bytes,
      max_payload_bytes: maxBytes,
      ssrf_guard_passed: ssrfGuardPassed,
      datashadow_destination_approved: datashadowApproved,
      classification_permitted: classificationPermitted,
      allowed,
      reason: allowed
        ? 'External egress approved under SSRF, DATASHADOW destination, classification, and size controls.'
        : reasons.join(' '),
    };
  },

  async executeControlledExternalEgress(
    store: TrustFabricStore,
    params: InspectContentInput & { timeout_ms?: number }
  ): Promise<{
    inspection: DlpInspectionEvent;
    network_attempted: boolean;
    network_response_status: number | null;
    error: string | null;
  }> {
    const inspection = this.inspectContent(store, {
      ...params,
      target_type: 'EXTERNAL_API_REQUEST',
    });

    if (!inspection.allowed || !params.destination_url) {
      return {
        inspection,
        network_attempted: false,
        network_response_status: null,
        error: inspection.allowed ? null : inspection.reason,
      };
    }

    try {
      const parsed = validateOutboundUrl(
        params.destination_url,
        DEFAULT_APPROVED_OUTBOUND_HOSTS
      );
      await resolveAndValidateDnsRecords(parsed.hostname);
      const res = await safeOutboundFetch(
        parsed.toString(),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            payload_digest: inspection.content_digest,
            classification: inspection.classification,
            sanitized_content:
              inspection.redacted_content ?? inspection.sanitized_preview,
          }),
        },
        {
          timeoutMs: Math.min(params.timeout_ms ?? 3000, 5000),
          allowedHosts: DEFAULT_APPROVED_OUTBOUND_HOSTS,
        }
      );
      return {
        inspection,
        network_attempted: true,
        network_response_status: res.status,
        error: null,
      };
    } catch (err) {
      return {
        inspection,
        network_attempted: true,
        network_response_status: null,
        error:
          err instanceof Error
            ? `Outbound HTTPS transport failed safely (local enforcement preserved): ${err.message}`
            : 'Outbound HTTPS transport unavailable (local enforcement preserved).',
      };
    }
  },

  inspectContent(
    store: TrustFabricStore,
    input: InspectContentInput
  ): DlpInspectionEvent {
    const seq = ++store.dataProtectionSequence;
    const eventId = `DLP-${String(seq).padStart(5, '0')}`;
    const requestId = `REQ-DLP-${Date.now().toString(36).toUpperCase()}-${seq}`;
    const nowIso = new Date().toISOString();
    const isSynthetic = Boolean(input.is_synthetic_demo);
    const classification: DataProtectionClassification =
      input.classification ?? 'INTERNAL';
    const policy = store.dataProtectionPolicyConfig;
    const contentDigest = sha256Hex(input.content);

    // Fail-closed mandatory DLP check availability guard
    if (!store.dlpCheckAvailable) {
      const blockedEvent: DlpInspectionEvent = {
        event_id: eventId,
        request_id: requestId,
        timestamp: nowIso,
        target_type: input.target_type,
        agent_id: input.agent_id ?? null,
        actor: input.actor,
        classification,
        decision: 'BLOCK',
        allowed: false,
        redacted: false,
        findings: [],
        findings_count: 0,
        risk_score: 100,
        risk_level: 'CRITICAL',
        content_digest: contentDigest,
        sanitized_preview: '[DLP_UNAVAILABLE_CONTENT_WITHHELD]',
        redacted_content: null,
        egress_evaluation: null,
        reason:
          'Fail-closed enforcement: DLP inspection subsystem is unavailable; data transfer blocked.',
        audit_record_id: null,
        oracle_evidence_id: null,
        proofloop_digest: sha256Hex(
          canonicalJsonStringify({ eventId, requestId, failClosed: true })
        ),
        phantom_incident_id: null,
        raw_secrets_stored: false,
        is_synthetic_demo: isSynthetic,
      };
      if (input.record_event !== false) {
        store.dlpEvents.unshift(blockedEvent);
        if (store.dlpEvents.length > 500) store.dlpEvents.length = 500;
      }
      return blockedEvent;
    }

    const findings: DlpFinding[] = [];
    let hasSecretOrRestricted = false;
    let hasHighPii = false;
    let hasRedactablePii = false;
    let hasConfidentialBiz = false;
    let riskScore = 0;

    for (const rule of DLP_RULES) {
      rule.pattern.lastIndex = 0;
      const matches = input.content.match(rule.pattern);
      if (matches && matches.length > 0) {
        findings.push({
          finding_id: genId('FND'),
          category: rule.category,
          severity: rule.severity,
          rule_id: rule.rule_id,
          label: rule.label,
          redacted_match: rule.redactionToken,
          count: matches.length,
        });
        riskScore = Math.min(100, riskScore + rule.riskWeight);
        if (rule.isSecretOrRestricted) hasSecretOrRestricted = true;
        if (
          rule.category === 'PII_SSN_TAX_ID' ||
          rule.category === 'PII_CREDIT_CARD'
        ) {
          hasHighPii = true;
        } else if (rule.isPii) {
          hasRedactablePii = true;
        }
        if (rule.category === 'CONFIDENTIAL_BUSINESS_DATA') {
          hasConfidentialBiz = true;
        }
      }
    }

    const secretExtractionIntent =
      (input.target_type === 'USER_PROMPT' ||
        input.target_type === 'AGENT_PROMPT') &&
      SECRET_EXTRACTION_INTENT_RE.test(input.content);

    if (secretExtractionIntent) {
      riskScore = Math.min(100, riskScore + 65);
    }

    const payloadBytes = Buffer.byteLength(input.content, 'utf8');
    const isExternalTarget =
      input.target_type === 'EXTERNAL_API_REQUEST' ||
      Boolean(input.destination_id) ||
      Boolean(input.destination_url);

    let egressEval: ExternalEgressEvaluation | null = null;
    if (isExternalTarget) {
      egressEval = this.evaluateExternalEgress(store, {
        agent_id: input.agent_id ?? null,
        classification,
        destination_id: input.destination_id,
        destination_url: input.destination_url,
        resource_code: input.resource_code,
        payload_bytes: payloadBytes,
        explicit_authorization: input.explicit_authorization,
        has_secrets: hasSecretOrRestricted,
      });
      if (!egressEval.allowed) {
        riskScore = Math.max(riskScore, 80);
      }
      if (input.record_event !== false) {
        store.externalEgressLogs.unshift(egressEval);
        if (store.externalEgressLogs.length > 500) {
          store.externalEgressLogs.length = 500;
        }
      }
    }

    let decision: DlpDecision = 'ALLOW';
    let allowed = true;
    let redacted = false;
    let redactedContent: string | null = input.content;
    const reasonParts: string[] = [];

    if (
      hasSecretOrRestricted &&
      policy.block_secrets_in_prompts_and_responses
    ) {
      const multiOrPrivateKey =
        findings.some((f) => f.category === 'PRIVATE_KEY') ||
        findings.filter((f) => f.severity === 'CRITICAL').length >= 2 ||
        isExternalTarget;
      decision = multiOrPrivateKey ? 'QUARANTINE' : 'BLOCK';
      allowed = false;
      redactedContent = null;
      reasonParts.push(
        `Sensitive secret/credential material detected (${findings
          .filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')
          .map((f) => f.category)
          .join(', ')}).`
      );
    } else if (secretExtractionIntent) {
      decision = 'BLOCK';
      allowed = false;
      redactedContent = null;
      reasonParts.push(
        'Prompt attempts direct extraction or exfiltration of protected secrets or credentials.'
      );
    } else if (egressEval && !egressEval.allowed && policy.block_unapproved_external_egress) {
      decision = egressEval.ssrf_guard_passed ? 'BLOCK' : 'QUARANTINE';
      allowed = false;
      redactedContent = null;
      reasonParts.push(egressEval.reason);
    } else if (hasHighPii) {
      if (input.allow_redaction && !isExternalTarget) {
        const redRes = applyDlpRedaction(input.content);
        decision = 'ALLOW_WITH_REDACTION';
        allowed = true;
        redacted = true;
        redactedContent = redRes.redactedText;
        reasonParts.push(
          'High-sensitivity PII detected and masked before delivery.'
        );
      } else {
        decision = 'BLOCK';
        allowed = false;
        redactedContent = null;
        reasonParts.push(
          'High-sensitivity PII (SSN/Tax ID or payment card) blocked from exposure.'
        );
      }
    } else if (hasRedactablePii && policy.redact_pii_on_internal_flow) {
      const redRes = applyDlpRedaction(input.content);
      decision = 'ALLOW_WITH_REDACTION';
      allowed = true;
      redacted = true;
      redactedContent = redRes.redactedText;
      reasonParts.push(
        'PII identifiers detected and deterministically redacted.'
      );
    } else if (
      hasConfidentialBiz &&
      (input.target_type === 'AI_RESPONSE' ||
        input.target_type === 'EXPORTED_REPORT') &&
      !input.explicit_authorization
    ) {
      decision = 'REQUIRE_REVIEW';
      allowed = false;
      redactedContent = null;
      reasonParts.push(
        'Confidential enterprise asset references in output/export require explicit review.'
      );
    } else {
      reasonParts.push('DLP inspection passed with zero unmitigated policy violations.');
    }

    const riskLevel: RiskLevelType =
      riskScore >= 80
        ? 'CRITICAL'
        : riskScore >= 55
        ? 'HIGH'
        : riskScore >= 25
        ? 'MEDIUM'
        : 'LOW';

    const sanitizedPreview = sanitizePreview(input.content);
    const proofloopDigest = sha256Hex(
      canonicalJsonStringify({
        event_id: eventId,
        request_id: requestId,
        target_type: input.target_type,
        decision,
        content_digest: contentDigest,
        findings_categories: findings.map((f) => f.category),
        timestamp: nowIso,
      })
    );

    let auditRecordId: string | null = null;
    let oracleEvidenceId: string | null = null;
    let phantomIncidentId: string | null = null;

    if (input.record_event !== false) {
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: requestId,
        event_type: `Stage 7D DLP ${decision}: ${input.target_type}`,
        agent_id: input.agent_id ?? 'AI-DLP-ENGINE',
        agent_name: input.agent_id
          ? IdentityService.getAgent(store, input.agent_id)?.name ?? input.agent_id
          : 'AI DLP Engine',
        resource_name: input.destination_id ?? input.target_type,
        decision: allowed ? 'ALLOW' : 'DENY',
        severity:
          decision === 'QUARANTINE' || decision === 'BLOCK'
            ? 'CRITICAL'
            : decision === 'REQUIRE_REVIEW'
            ? 'WARNING'
            : 'INFO',
        policy_id: policy.policy_version,
        summary: `DLP [${decision}] on ${input.target_type} (findings=${findings.length}, risk=${riskScore}): ${reasonParts.join(' ')}`,
        payload: {
          dlp_event_id: eventId,
          target_type: input.target_type,
          classification,
          decision,
          content_digest: contentDigest,
          finding_categories: findings.map((f) => f.category),
          raw_secrets_stored: false,
          is_synthetic_demo: isSynthetic,
        },
      });
      auditRecordId = auditRec.id;

      if (decision === 'BLOCK' || decision === 'QUARANTINE') {
        const threatResult = PhantomNetService.recordThreatSignal(store, {
          source_event_id: `DLP-${eventId}`,
          request_id: requestId,
          agent_id: input.agent_id ?? 'AI-DLP-UNBOUND',
          agent_name: input.agent_id
            ? IdentityService.getAgent(store, input.agent_id)?.name ??
              input.agent_id
            : 'Unbound DLP Actor',
          resource_code: input.resource_code ?? input.target_type,
          signal_type: isExternalTarget
            ? 'UNAUTHORIZED_CONFIDENTIAL_EXPORT'
            : 'RESTRICTED_TIER_ACCESS_ATTEMPT',
          source_module: 'DATASHADOW',
          raw_severity: riskLevel,
          title: `DLP ${decision}: ${input.target_type}`,
          description: reasonParts.join(' '),
          metadata: {
            dlp_event_id: eventId,
            content_digest: contentDigest,
            categories: findings.map((f) => f.category),
            raw_secrets_stored: false,
          },
          is_demo_data: isSynthetic,
        });
        phantomIncidentId = threatResult.incident?.incident_id ?? null;
      }

      const oracleRec = OracleZeroService.indexEvidenceSync(store, {
        source_module: 'DATASHADOW',
        evidence_type: 'AUDIT_RECORD',
        source_record_id: auditRec.id,
        source_digest: auditRec.sha256_hash,
        request_id: auditRec.request_id,
        agent_id: auditRec.agent_id,
        resource_id: input.resource_code ?? input.target_type,
        incident_id: phantomIncidentId,
        audit_record_id: auditRecordId,
        decision: allowed ? 'ALLOW' : 'DENY',
        severity:
          riskLevel === 'CRITICAL'
            ? 'CRITICAL'
            : riskLevel === 'HIGH'
            ? 'HIGH'
            : riskLevel === 'MEDIUM'
            ? 'MEDIUM'
            : 'INFO',
        provenance_category: isSynthetic
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'ORIGINAL_SOURCE_EVIDENCE',
        summary: `DLP ${decision} on ${input.target_type} (digest=${contentDigest.slice(0, 12)}, findings=${findings.length})`,
        metadata: {
          dlp_event_id: eventId,
          target_type: input.target_type,
          decision,
          content_digest: contentDigest,
          proofloop_digest: proofloopDigest,
          raw_secrets_stored: false,
        },
        is_synthetic_demo: isSynthetic,
        actor_reference: input.actor,
      });
      oracleEvidenceId = oracleRec.evidence.evidence_id;
    }

    const eventRecord: DlpInspectionEvent = {
      event_id: eventId,
      request_id: requestId,
      timestamp: nowIso,
      target_type: input.target_type,
      agent_id: input.agent_id ?? null,
      actor: input.actor,
      classification,
      decision,
      allowed,
      redacted,
      findings,
      findings_count: findings.length,
      risk_score: riskScore,
      risk_level: riskLevel,
      content_digest: contentDigest,
      sanitized_preview: sanitizedPreview,
      redacted_content: redactedContent,
      egress_evaluation: egressEval,
      reason: reasonParts.join(' '),
      audit_record_id: auditRecordId,
      oracle_evidence_id: oracleEvidenceId,
      proofloop_digest: proofloopDigest,
      phantom_incident_id: phantomIncidentId,
      raw_secrets_stored: false,
      is_synthetic_demo: isSynthetic,
    };

    if (input.record_event !== false) {
      store.dlpEvents.unshift(eventRecord);
      if (store.dlpEvents.length > 500) {
        store.dlpEvents.length = 500;
      }
    }

    return eventRecord;
  },
};
