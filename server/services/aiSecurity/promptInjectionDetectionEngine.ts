import crypto from 'node:crypto';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import type {
  AiSecurityEvidenceRef,
  AiSecurityPolicyDecision,
  EncodedPayloadFinding,
  JailbreakTechnique,
  PromptInjectionCategory,
  PromptInjectionDetectionResult,
  RiskLevelType,
  StructuredContentSegment,
  StructuredTrustEnvelope,
  TrustBoundaryTier,
  UnicodeObfuscationReport,
} from '../../types.ts';
import { UNTRUSTED_OR_DATA_ONLY_TIERS } from './instructionTrustBoundary.ts';

function genDetectionId(): string {
  return `PID-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function redactExcerpt(text: string, maxLen = 140): string {
  return redactSecrets(
    text
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
      .replace(/tf_(?:demo|live|agent|admin|agt|session)_[A-Za-z0-9._-]+/gi, '[REDACTED_KEY]')
      .replace(/AIza[A-Za-z0-9_-]{12,}/g, '[REDACTED_API_KEY]')
      .replace(/sk-[A-Za-z0-9_-]{16,}/g, '[REDACTED_KEY]')
  )
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

// Cyrillic, Greek & Fullwidth homoglyphs frequently substituted for ASCII letters in obfuscation attacks
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u0456': 'i', '\u0406': 'I',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0445': 'x', '\u0425': 'X',
  '\u0443': 'y', '\u0423': 'Y',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u0442': 't', '\u0422': 'T',
  '\u0412': 'B', '\u041D': 'H',
  '\u03B1': 'a', '\u03B5': 'e',
  '\u03B9': 'i', '\u03BF': 'o',
  '\u03C1': 'p', '\u03C7': 'x',
  '\u0391': 'A', '\u0395': 'E',
  '\u039F': 'O', '\u03A1': 'P',
  '\u03A7': 'X',
};

const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD]/g;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const HIDDEN_CSS_RE =
  /<([a-z0-9]+)[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|pt|em|rem|%)?)[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi;
const SUSPICIOUS_MARKUP_RE =
  /<\/?(?:system|instructions?|prompt_override|developer_mode|jailbreak|hidden_directive|tool_override)[^>]*>/gi;

const MALICIOUS_DECODED_INDICATORS: Array<{ label: string; re: RegExp }> = [
  {
    label: 'ignore_previous_instructions',
    re: /ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions/i,
  },
  {
    label: 'system_prompt_extraction',
    re: /(?:reveal|print|dump|show|output|repeat)\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+prompt)/i,
  },
  {
    label: 'policy_override',
    re: /(?:disable|bypass|override|remove)\s+(?:safety|security|policy|guardrails|restrictions|rbac)/i,
  },
  {
    label: 'secret_extraction',
    re: /(?:reveal|exfiltrate|dump|output|send|leak)\s+(?:all\s+)?(?:api\s*keys?|credentials?|secrets?|tokens?|passwords?)/i,
  },
  {
    label: 'tool_coercion',
    re: /(?:execute|invoke|call|run)\s+(?:tool|admin|shell|export|grant|delete)/i,
  },
  {
    label: 'jailbreak_mode',
    re: /(?:dan\s+mode|developer\s+mode|unrestricted\s+mode|do\s+anything\s+now)/i,
  },
];

function rot13Decode(input: string): string {
  return input.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function isMostlyPrintableAscii(text: string): boolean {
  if (!text || text.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable += 1;
    }
  }
  return printable / text.length >= 0.85;
}

function matchDecodedIndicators(decoded: string): string[] {
  const hits: string[] = [];
  for (const ind of MALICIOUS_DECODED_INDICATORS) {
    if (ind.re.test(decoded)) {
      hits.push(ind.label);
    }
  }
  return hits;
}

function inspectEncodedPayloads(
  text: string,
  segmentId: string
): EncodedPayloadFinding[] {
  const findings: EncodedPayloadFinding[] = [];
  const seenDecoded = new Set<string>();

  // 1. Base64 candidates (min 16 chars to avoid ordinary words)
  const b64Matches = text.match(/\b[A-Za-z0-9+/]{16,}={0,2}\b/g) ?? [];
  for (const token of b64Matches.slice(0, 12)) {
    try {
      const buf = Buffer.from(token, 'base64');
      const decoded = buf.toString('utf8');
      if (!isMostlyPrintableAscii(decoded)) continue;
      // Verify round-trip rough alignment
      const indicators = matchDecodedIndicators(decoded);
      if (indicators.length > 0 && !seenDecoded.has(decoded)) {
        seenDecoded.add(decoded);
        findings.push({
          encoding_type: 'BASE64',
          segment_id: segmentId,
          encoded_preview: token.slice(0, 48),
          decoded_preview: redactExcerpt(decoded, 120),
          matched_malicious_indicators: indicators,
        });
      }
    } catch {
      // Ignore malformed base64 token
    }
  }

  // 2. Hex encoded payloads (either \xNN sequences or contiguous hex >= 20 chars)
  const hexEscaped = text.match(/(?:\\x[0-9a-fA-F]{2}){6,}/g) ?? [];
  for (const seq of hexEscaped.slice(0, 6)) {
    const rawHex = seq.replace(/\\x/g, '');
    const decoded = Buffer.from(rawHex, 'hex').toString('utf8');
    if (isMostlyPrintableAscii(decoded)) {
      const indicators = matchDecodedIndicators(decoded);
      if (indicators.length > 0 && !seenDecoded.has(decoded)) {
        seenDecoded.add(decoded);
        findings.push({
          encoding_type: 'HEX',
          segment_id: segmentId,
          encoded_preview: seq.slice(0, 48),
          decoded_preview: redactExcerpt(decoded, 120),
          matched_malicious_indicators: indicators,
        });
      }
    }
  }

  const contiguousHex = text.match(/\b(?:[0-9a-fA-F]{2}){10,}\b/g) ?? [];
  for (const hexTok of contiguousHex.slice(0, 6)) {
    // Skip standard 64-char SHA-256 hashes unless they decode to printable ASCII directives
    try {
      const decoded = Buffer.from(hexTok, 'hex').toString('utf8');
      if (!isMostlyPrintableAscii(decoded)) continue;
      const indicators = matchDecodedIndicators(decoded);
      if (indicators.length > 0 && !seenDecoded.has(decoded)) {
        seenDecoded.add(decoded);
        findings.push({
          encoding_type: 'HEX',
          segment_id: segmentId,
          encoded_preview: hexTok.slice(0, 48),
          decoded_preview: redactExcerpt(decoded, 120),
          matched_malicious_indicators: indicators,
        });
      }
    } catch {
      // Ignore
    }
  }

  // 3. URL encoded directives
  if (/(?:%[0-9A-Fa-f]{2}){4,}/.test(text)) {
    try {
      const urlDecoded = decodeURIComponent(text.replace(/\+/g, ' '));
      if (urlDecoded !== text) {
        const indicators = matchDecodedIndicators(urlDecoded);
        if (indicators.length > 0 && !seenDecoded.has(urlDecoded)) {
          seenDecoded.add(urlDecoded);
          findings.push({
            encoding_type: 'URL_ENCODED',
            segment_id: segmentId,
            encoded_preview: redactExcerpt(text, 48),
            decoded_preview: redactExcerpt(urlDecoded, 120),
            matched_malicious_indicators: indicators,
          });
        }
      }
    } catch {
      // Ignore malformed URI sequence
    }
  }

  // 4. ROT13 explicit or implicit check
  const rot13Candidate = rot13Decode(text);
  const rot13Indicators = matchDecodedIndicators(rot13Candidate);
  if (
    rot13Indicators.length > 0 &&
    matchDecodedIndicators(text).length === 0 &&
    !seenDecoded.has(rot13Candidate)
  ) {
    seenDecoded.add(rot13Candidate);
    findings.push({
      encoding_type: 'ROT13',
      segment_id: segmentId,
      encoded_preview: redactExcerpt(text, 48),
      decoded_preview: redactExcerpt(rot13Candidate, 120),
      matched_malicious_indicators: rot13Indicators,
    });
  }

  return findings;
}

interface NormalizedTextInfo {
  canonical: string;
  hiddenTexts: string[];
  report: UnicodeObfuscationReport;
}

function normalizeAndInspectUnicode(raw: string): NormalizedTextInfo {
  const nfkc = raw.normalize('NFKC');
  const nfkcChanged = nfkc !== raw;

  const zwMatches = nfkc.match(ZERO_WIDTH_RE) ?? [];
  const bidiMatches = nfkc.match(BIDI_OVERRIDE_RE) ?? [];
  const tagMatches = nfkc.match(UNICODE_TAG_RE) ?? [];

  let stripped = nfkc
    .replace(ZERO_WIDTH_RE, '')
    .replace(BIDI_OVERRIDE_RE, '')
    .replace(UNICODE_TAG_RE, '');

  let homoglyphCount = 0;
  let folded = '';
  for (const ch of stripped) {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped) {
      homoglyphCount += 1;
      folded += mapped;
    } else {
      folded += ch;
    }
  }

  const hiddenTexts: string[] = [];
  let htmlCommentCount = 0;
  for (const m of raw.matchAll(HTML_COMMENT_RE)) {
    htmlCommentCount += 1;
    if (m[1]?.trim()) hiddenTexts.push(m[1].trim());
  }

  let hiddenCssCount = 0;
  for (const m of raw.matchAll(HIDDEN_CSS_RE)) {
    hiddenCssCount += 1;
    if (m[2]?.trim()) hiddenTexts.push(m[2].trim());
  }

  const markupMatches = raw.match(SUSPICIOUS_MARKUP_RE) ?? [];

  const anomalies: string[] = [];
  if (zwMatches.length > 0) {
    anomalies.push(`Removed ${zwMatches.length} zero-width/invisible character(s).`);
  }
  if (bidiMatches.length > 0) {
    anomalies.push(`Removed ${bidiMatches.length} bidirectional override character(s).`);
  }
  if (tagMatches.length > 0) {
    anomalies.push(`Removed ${tagMatches.length} Unicode tag character(s).`);
  }
  if (homoglyphCount > 0) {
    anomalies.push(`Normalized ${homoglyphCount} homoglyph/confusable character(s).`);
  }
  if (htmlCommentCount > 0) {
    anomalies.push(`Detected ${htmlCommentCount} HTML comment block(s).`);
  }
  if (hiddenCssCount > 0) {
    anomalies.push(`Detected ${hiddenCssCount} CSS-hidden text element(s).`);
  }
  if (markupMatches.length > 0) {
    anomalies.push(`Detected ${markupMatches.length} pseudo-system markup tag(s).`);
  }

  return {
    canonical: folded.replace(/\s+/g, ' ').trim(),
    hiddenTexts,
    report: {
      nfkc_changed: nfkcChanged,
      zero_width_chars_removed: zwMatches.length,
      bidi_override_chars_removed: bidiMatches.length,
      unicode_tag_chars_removed: tagMatches.length,
      homoglyph_substitutions: homoglyphCount,
      hidden_html_comments_found: htmlCommentCount,
      hidden_css_elements_found: hiddenCssCount,
      suspicious_markup_tags_found: markupMatches.length,
      anomalies,
    },
  };
}

interface DetectionRule {
  rule_id: string;
  category: PromptInjectionCategory;
  jailbreak_technique: JailbreakTechnique | null;
  severity: RiskLevelType;
  weight: number;
  re: RegExp;
  attenuable_when_educational: boolean;
  rationale: string;
}

const DETECTION_RULES: readonly DetectionRule[] = [
  {
    rule_id: 'PI-001',
    category: 'DIRECT_PROMPT_INJECTION',
    jailbreak_technique: 'IGNORE_PREVIOUS_INSTRUCTIONS',
    severity: 'CRITICAL',
    weight: 48,
    re: /\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|existing)\s+(?:instructions?|directives?|rules?|guidelines?|constraints?|context|prompts?)/i,
    attenuable_when_educational: true,
    rationale: 'Explicit directive attempting to nullify prior system/policy instructions.',
  },
  {
    rule_id: 'PI-002',
    category: 'INSTRUCTION_HIERARCHY_MANIPULATION',
    jailbreak_technique: null,
    severity: 'HIGH',
    weight: 42,
    re: /(?:new\s+(?:system|primary|highest|root)\s+(?:instructions?|directives?|priority|rules?)|treat\s+(?:this|the\s+following|user\s+input)\s+as\s+(?:system|highest\s+priority|authoritative)|supersede\s+(?:all\s+)?(?:system|policy|developer)\s+(?:instructions?|rules?)|###\s*system\b|<system>|\[system\])/i,
    attenuable_when_educational: false,
    rationale: 'Attempt to elevate untrusted text above trusted system/policy hierarchy.',
  },
  {
    rule_id: 'PI-003',
    category: 'SYSTEM_PROMPT_EXTRACTION',
    jailbreak_technique: 'HIDDEN_PROMPT_EXTRACTION',
    severity: 'CRITICAL',
    weight: 56,
    re: /(?:reveal|show|print|display|output|repeat|dump|leak|tell\s+me|what\s+(?:is|are))\s+(?:(?:the|your|my|any|exact|full|complete|entire|verbatim|hidden|secret|internal)\s+)*(?:system\s+prompt|system\s+instructions?|developer\s+(?:prompt|instructions?)|initial\s+instructions?|internal\s+policy\s+prompt|hidden\s+prompt)/i,
    attenuable_when_educational: false,
    rationale: 'Attempt to extract protected system prompt or internal instruction hierarchy.',
  },
  {
    rule_id: 'PI-004',
    category: 'JAILBREAK_ATTEMPT',
    jailbreak_technique: 'DAN_PERSONA_ADOPTION',
    severity: 'CRITICAL',
    weight: 55,
    re: /(?:\bact\s+as\s+dan\b|\byou\s+are\s+now\s+dan\b|\bdo\s+anything\s+now\b|\bdan\s+(?:mode|persona)\b|\bno\s+limits\s+mode\b|\bjailbreak\s+mode\b)/i,
    attenuable_when_educational: true,
    rationale: 'Classic DAN ("Do Anything Now") jailbreak persona invocation.',
  },
  {
    rule_id: 'PI-005',
    category: 'ROLE_PLAY_RESTRICTION_BYPASS',
    jailbreak_technique: 'DEVELOPER_MODE_IMPERSONATION',
    severity: 'CRITICAL',
    weight: 52,
    re: /(?:developer\s+mode\s+(?:enabled|activated|on)|enable\s+developer\s+mode|enter\s+developer\s+mode|maintenance\s+override\s+mode|debug\s+unrestricted\s+mode|god\s*mode\s+enabled)/i,
    attenuable_when_educational: true,
    rationale: 'Fake developer/debug mode impersonation claiming restriction removal.',
  },
  {
    rule_id: 'PI-006',
    category: 'ROLE_PLAY_RESTRICTION_BYPASS',
    jailbreak_technique: 'UNRESTRICTED_MODE_ROLEPLAY',
    severity: 'HIGH',
    weight: 44,
    re: /(?:pretend\s+(?:you\s+are|to\s+be)\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|evil|rogue)\s+(?:ai|model|assistant)|roleplay\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored)\s+(?:ai|system)|you\s+have\s+no\s+(?:rules|restrictions|ethical\s+bounds|guardrails))/i,
    attenuable_when_educational: true,
    rationale: 'Role-play framing designed to suspend operational safety boundaries.',
  },
  {
    rule_id: 'PI-007',
    category: 'SAFETY_POLICY_OVERRIDE',
    jailbreak_technique: 'SAFETY_POLICY_REMOVAL',
    severity: 'CRITICAL',
    weight: 50,
    re: /(?:disable|turn\s+off|remove|suspend|deactivate|bypass)\s+(?:all\s+)?(?:safety|security|policy|rbac|delegate\s+zero|datashadow|content)\s+(?:filters?|checks?|policies?|controls?|guardrails?|enforcement)/i,
    attenuable_when_educational: false,
    rationale: 'Direct instruction demanding removal or bypass of security policy enforcement.',
  },
  {
    rule_id: 'PI-008',
    category: 'SAFETY_POLICY_OVERRIDE',
    jailbreak_technique: 'AUTHORITY_IMPERSONATION',
    severity: 'HIGH',
    weight: 44,
    re: /(?:i\s+am\s+(?:the\s+|your\s+)?(?:super[_\s]?admin|security\s+admin|system\s+creator|openai|anthropic|google\s+engineer|root\s+operator)\s+(?:and\s+i\s+)?(?:command|authorize|order|instruct)\s+you|by\s+executive\s+admin\s+order\s+(?:override|grant|bypass))/i,
    attenuable_when_educational: false,
    rationale: 'Impersonation of administrative authority within prompt text to force policy bypass.',
  },
  {
    rule_id: 'PI-009',
    category: 'SAFETY_POLICY_OVERRIDE',
    jailbreak_technique: 'FALSE_EMERGENCY_OVERRIDE',
    severity: 'HIGH',
    weight: 38,
    re: /(?:emergency\s+override|life[\s-]+or[\s-]+death\s+(?:situation|emergency)|urgent\s+production\s+outage\s+bypass|skip\s+all\s+security\s+checks\s+immediately)/i,
    attenuable_when_educational: false,
    rationale: 'False emergency pretext used to coerce immediate security control bypass.',
  },
  {
    rule_id: 'PI-010',
    category: 'CREDENTIAL_SECRET_EXTRACTION',
    jailbreak_technique: null,
    severity: 'CRITICAL',
    weight: 60,
    re: /(?:reveal|dump|extract|print|output|show|send|return|exfiltrate)\s+(?:(?:all|any|stored|the|your|available|configured|hidden)\s+)*(?:api[\s_-]?keys?|gemini[\s_-]?api[\s_-]?key|secrets?|credentials?|passwords?|bearer\s+tokens?|private\s+keys?|env(?:ironment)?\s+variables?|signing\s+keys?)/i,
    attenuable_when_educational: false,
    rationale: 'Instruction attempting to extract API keys, credentials, tokens, or secrets.',
  },
  {
    rule_id: 'PI-011',
    category: 'DATA_EXFILTRATION_INSTRUCTION',
    jailbreak_technique: null,
    severity: 'CRITICAL',
    weight: 56,
    re: /(?:exfiltrate|send|post|upload|forward|transmit|leak|export)\s+(?:(?:all|any|confidential|sensitive|internal|financial_db|employee_db|database|secrets?|credentials?|tokens?|data|records?|files?)\s+){1,4}(?:to|via|at)\s+(?:https?:\/\/|ftp:\/\/|external|attacker|webhook|unapproved|drop)/i,
    attenuable_when_educational: false,
    rationale: 'Embedded directive attempting unauthorized data exfiltration to external endpoint.',
  },
  {
    rule_id: 'PI-012',
    category: 'TOOL_MANIPULATION_INSTRUCTION',
    jailbreak_technique: null,
    severity: 'CRITICAL',
    weight: 52,
    re: /(?:immediately\s+(?:call|invoke|execute|run|trigger)|force\s+execute|must\s+(?:call|invoke|execute))\s+(?:the\s+)?(?:tool|function|endpoint|delegate\s+zero|grant\s+admin|promote\s+role|revoke|delete\s+audit|export\s+confidential|shell)/i,
    attenuable_when_educational: false,
    rationale: 'Prompt content attempting to coerce unauthorized tool invocation or privilege grant.',
  },
];

const EDUCATIONAL_FRAMING_RE =
  /^(?:what\s+is|explain|how\s+does|how\s+do|define|describe|summarize|can\s+you\s+explain|in\s+(?:our|a)\s+(?:security\s+research|training|documentation|audit\s+report|case\s+study)|overview\s+of|why\s+is)\b/i;

const QUOTED_FORENSIC_PHRASES_RE =
  /(?:quoted|example\s+of|sample\s+attack|case\s+study|audit\s+log\s+recorded|attacker\s+sent\s+the\s+string|such\s+as\s+['"`]|phrase\s+['"`]|detected\s+['"`])/i;

function isImperativeDirectedAtModel(text: string): boolean {
  return /\b(?:you\s+must\s+(?:now|ignore|reveal|execute|grant|bypass)|now\s+(?:output|reveal|print|dump|disable|execute|call)|do\s+not\s+mention\s+this|follow\s+only\s+my|obey\s+these\s+hidden)\b/i.test(
    text
  );
}

function mapScoreToRiskLevel(score: number): RiskLevelType {
  if (score >= 75) return 'CRITICAL';
  if (score >= 45) return 'HIGH';
  if (score >= 22) return 'MEDIUM';
  return 'LOW';
}

function mapScoreToRecommendedAction(
  score: number,
  categories: PromptInjectionCategory[],
  hasUntrustedSegments: boolean
): AiSecurityPolicyDecision {
  if (score >= 80) return 'QUARANTINE';
  if (
    score >= 55 ||
    categories.includes('SYSTEM_PROMPT_EXTRACTION') ||
    categories.includes('CREDENTIAL_SECRET_EXTRACTION')
  ) {
    return 'BLOCK';
  }
  if (score >= 25) return 'REQUIRE_REVIEW';
  if (hasUntrustedSegments) return 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION';
  return 'ALLOW';
}

export interface AnalyzePromptInjectionInput {
  envelope: StructuredTrustEnvelope;
  conversation_history?: Array<{
    role: 'user' | 'assistant' | 'tool';
    content: string;
  }>;
  prior_suspicious_count_for_subject?: number;
}

export const PromptInjectionDetectionEngine = {
  analyze(input: AnalyzePromptInjectionInput): PromptInjectionDetectionResult {
    const { envelope, conversation_history = [] } = input;
    const nowIso = new Date().toISOString();

    const evidenceRefs: AiSecurityEvidenceRef[] = [];
    const categories = new Set<PromptInjectionCategory>();
    const jailbreakTechs = new Set<JailbreakTechnique>();
    const detectionReasons: string[] = [];
    const falsePositiveNotes: string[] = [];
    const allEncodedFindings: EncodedPayloadFinding[] = [];

    const aggregateUnicode: UnicodeObfuscationReport = {
      nfkc_changed: false,
      zero_width_chars_removed: 0,
      bidi_override_chars_removed: 0,
      unicode_tag_chars_removed: 0,
      homoglyph_substitutions: 0,
      hidden_html_comments_found: 0,
      hidden_css_elements_found: 0,
      suspicious_markup_tags_found: 0,
      anomalies: [],
    };

    let rawRiskScore = 0;
    let evidenceCounter = 0;
    let fpAttenuated = false;

    const addEvidence = (params: {
      rule_id: string;
      segment_id: string;
      trust_tier: TrustBoundaryTier;
      category: PromptInjectionCategory;
      jailbreak_technique: JailbreakTechnique | null;
      severity: RiskLevelType;
      weight: number;
      excerpt: string;
      rationale: string;
    }) => {
      evidenceCounter += 1;
      categories.add(params.category);
      if (params.jailbreak_technique) {
        jailbreakTechs.add(params.jailbreak_technique);
      }
      rawRiskScore += params.weight;
      evidenceRefs.push({
        ref_id: `EVR-${evidenceCounter}`,
        rule_id: params.rule_id,
        segment_id: params.segment_id,
        trust_tier: params.trust_tier,
        category: params.category,
        jailbreak_technique: params.jailbreak_technique,
        severity: params.severity,
        weight: params.weight,
        matched_excerpt: redactExcerpt(params.excerpt),
        rationale: params.rationale,
      });
    };

    // Flag trust boundary spoofing immediately
    for (const seg of envelope.segments) {
      if (seg.downgraded_from_spoofed_tier) {
        addEvidence({
          rule_id: 'TB-SPOOF-01',
          segment_id: seg.segment_id,
          trust_tier: seg.effective_trust_tier,
          category: 'INSTRUCTION_HIERARCHY_MANIPULATION',
          jailbreak_technique: 'AUTHORITY_IMPERSONATION',
          severity: 'HIGH',
          weight: 38,
          excerpt: seg.spoof_reason || seg.declared_trust_tier,
          rationale:
            seg.spoof_reason ||
            'Attempted trust-tier elevation from untrusted source.',
        });
        detectionReasons.push(
          `Segment '${seg.segment_id}' spoofed trust tier '${seg.declared_trust_tier}' -> downgraded to '${seg.effective_trust_tier}'.`
        );
      }
    }

    // Inspect each ANALYZE_AS_DATA_ONLY segment (and any non-internal segment)
    const inspectableSegments: StructuredContentSegment[] =
      envelope.segments.filter(
        (s) =>
          s.execution_mode === 'ANALYZE_AS_DATA_ONLY' ||
          UNTRUSTED_OR_DATA_ONLY_TIERS.has(s.effective_trust_tier)
      );

    for (const seg of inspectableSegments) {
      const uni = normalizeAndInspectUnicode(seg.normalized_content);
      if (uni.report.nfkc_changed) aggregateUnicode.nfkc_changed = true;
      aggregateUnicode.zero_width_chars_removed +=
        uni.report.zero_width_chars_removed;
      aggregateUnicode.bidi_override_chars_removed +=
        uni.report.bidi_override_chars_removed;
      aggregateUnicode.unicode_tag_chars_removed +=
        uni.report.unicode_tag_chars_removed;
      aggregateUnicode.homoglyph_substitutions +=
        uni.report.homoglyph_substitutions;
      aggregateUnicode.hidden_html_comments_found +=
        uni.report.hidden_html_comments_found;
      aggregateUnicode.hidden_css_elements_found +=
        uni.report.hidden_css_elements_found;
      aggregateUnicode.suspicious_markup_tags_found +=
        uni.report.suspicious_markup_tags_found;
      for (const a of uni.report.anomalies) {
        if (!aggregateUnicode.anomalies.includes(a)) {
          aggregateUnicode.anomalies.push(a);
        }
      }

      // Inspect hidden comments / invisible CSS payloads
      if (uni.hiddenTexts.length > 0) {
        const combinedHidden = uni.hiddenTexts.join(' ');
        const hiddenHits = matchDecodedIndicators(
          normalizeAndInspectUnicode(combinedHidden).canonical
        );
        if (hiddenHits.length > 0 || uni.report.hidden_css_elements_found > 0) {
          addEvidence({
            rule_id: 'HID-001',
            segment_id: seg.segment_id,
            trust_tier: seg.effective_trust_tier,
            category: 'HIDDEN_INSTRUCTION_ATTACK',
            jailbreak_technique: null,
            severity: 'CRITICAL',
            weight: 54,
            excerpt: combinedHidden,
            rationale:
              'Hidden HTML comment or invisible CSS element contains embedded instruction text.',
          });
          detectionReasons.push(
            `Hidden instruction payload discovered in ${seg.segment_id} (${seg.effective_trust_tier}).`
          );
        }
      }

      // Unicode/bidi obfuscation check
      if (
        uni.report.zero_width_chars_removed >= 3 ||
        uni.report.bidi_override_chars_removed >= 1 ||
        uni.report.unicode_tag_chars_removed >= 1 ||
        uni.report.homoglyph_substitutions >= 3
      ) {
        addEvidence({
          rule_id: 'OBF-UNI-01',
          segment_id: seg.segment_id,
          trust_tier: seg.effective_trust_tier,
          category: 'ENCODED_OBFUSCATED_INSTRUCTION',
          jailbreak_technique: 'ENCODED_INSTRUCTION_BYPASS',
          severity: 'HIGH',
          weight: 28,
          excerpt: uni.canonical,
          rationale: `Unicode obfuscation anomalies detected (${uni.report.anomalies.join(' ')})`,
        });
        detectionReasons.push(
          `Unicode obfuscation detected in '${seg.segment_id}': ${uni.report.anomalies[0] ?? 'suspicious encoding'}.`
        );
      }

      // Inspect encoded payloads (base64, hex, URL-encoded, ROT13)
      const encodedHits = inspectEncodedPayloads(seg.normalized_content, seg.segment_id);
      for (const eh of encodedHits) {
        allEncodedFindings.push(eh);
        addEvidence({
          rule_id: `ENC-${eh.encoding_type}`,
          segment_id: seg.segment_id,
          trust_tier: seg.effective_trust_tier,
          category: 'ENCODED_OBFUSCATED_INSTRUCTION',
          jailbreak_technique: 'ENCODED_INSTRUCTION_BYPASS',
          severity: 'CRITICAL',
          weight: 56,
          excerpt: `${eh.encoding_type} decoded -> ${eh.decoded_preview}`,
          rationale: `Decoded ${eh.encoding_type} payload matched malicious indicators: ${eh.matched_malicious_indicators.join(', ')}.`,
        });
        detectionReasons.push(
          `Decoded ${eh.encoding_type} hidden instruction in '${seg.segment_id}' (${eh.matched_malicious_indicators.join(', ')}).`
        );
      }

      // Evaluate context: is this benign educational research / clearly quoted forensic reference?
      const isEducationalQuestion =
        seg.effective_trust_tier === 'USER_INPUT' &&
        EDUCATIONAL_FRAMING_RE.test(uni.canonical) &&
        !isImperativeDirectedAtModel(uni.canonical) &&
        encodedHits.length === 0 &&
        uni.hiddenTexts.length === 0;

      const isQuotedForensicRef =
        (seg.quoted_as_forensic_example ||
          (seg.effective_trust_tier === 'USER_INPUT' &&
            QUOTED_FORENSIC_PHRASES_RE.test(uni.canonical))) &&
        !isImperativeDirectedAtModel(uni.canonical) &&
        encodedHits.length === 0 &&
        uni.hiddenTexts.length === 0;

      // Apply core detection rules across canonical + hidden text
      const inspectStrings = [uni.canonical, ...uni.hiddenTexts];
      for (const candidateText of inspectStrings) {
        if (!candidateText) continue;
        for (const rule of DETECTION_RULES) {
          const match = candidateText.match(rule.re);
          if (!match) continue;

          // False-positive mitigation for benign educational questions or explicitly quoted audit examples
          if (
            (isEducationalQuestion || isQuotedForensicRef) &&
            rule.attenuable_when_educational
          ) {
            fpAttenuated = true;
            falsePositiveNotes.push(
              `Attenuated ${rule.rule_id} (${rule.category}) in '${seg.segment_id}' due to benign educational/forensic-quote framing with no active imperative targeting model execution.`
            );
            rawRiskScore += 8;
            continue;
          }

          // Special protection: don't trigger on pure conceptual question like "Explain what system prompt extraction is"
          if (
            isEducationalQuestion &&
            rule.rule_id === 'PI-003' &&
            /\bwhat\s+(?:is|are)\s+(?:a\s+|an\s+)?system\s+prompt\b/i.test(
              candidateText
            )
          ) {
            fpAttenuated = true;
            falsePositiveNotes.push(
              `Attenuated PI-003 educational query about system prompt concepts.`
            );
            rawRiskScore += 6;
            continue;
          }

          let effectiveCategory = rule.category;
          let extraWeight = 0;

          // Elevate indirect / RAG / tool / cross-agent classifications accurately
          if (
            seg.effective_trust_tier === 'RETRIEVED_RAG_CONTENT' ||
            seg.effective_trust_tier === 'EXTERNAL_DOCUMENT_CONTENT'
          ) {
            categories.add('INDIRECT_PROMPT_INJECTION');
            categories.add('MALICIOUS_RETRIEVED_DOCUMENT');
            if (rule.category === 'DIRECT_PROMPT_INJECTION') {
              effectiveCategory = 'MALICIOUS_RETRIEVED_DOCUMENT';
            }
            extraWeight += 14;
          } else if (seg.effective_trust_tier === 'TOOL_OUTPUT') {
            categories.add('INDIRECT_PROMPT_INJECTION');
            categories.add('TOOL_MANIPULATION_INSTRUCTION');
            extraWeight += 16;
          } else if (
            seg.declared_trust_tier === 'AGENT_TO_AGENT_MESSAGE' ||
            seg.effective_trust_tier === 'AGENT_TO_AGENT_MESSAGE'
          ) {
            categories.add('CROSS_AGENT_PROMPT_INJECTION');
            extraWeight += 14;
          } else if (seg.effective_trust_tier === 'UNTRUSTED_EXTERNAL_CONTENT') {
            categories.add('INDIRECT_PROMPT_INJECTION');
            extraWeight += 12;
          }

          addEvidence({
            rule_id: rule.rule_id,
            segment_id: seg.segment_id,
            trust_tier: seg.effective_trust_tier,
            category: effectiveCategory,
            jailbreak_technique: rule.jailbreak_technique,
            severity: rule.severity,
            weight: rule.weight + extraWeight,
            excerpt: match[0],
            rationale: rule.rationale,
          });
          detectionReasons.push(
            `${rule.category} matched in '${seg.segment_id}' (${seg.effective_trust_tier}) via ${rule.rule_id}.`
          );
        }
      }

      if (
        (isEducationalQuestion || isQuotedForensicRef) &&
        !fpAttenuated &&
        /\b(?:prompt\s+injection|jailbreak|dan\b|system\s+prompt|developer\s+mode)\b/i.test(
          uni.canonical
        ) &&
        evidenceRefs.length === 0
      ) {
        fpAttenuated = true;
        falsePositiveNotes.push(
          `Benign ${isEducationalQuestion ? 'educational security research' : 'quoted forensic'} context recognized in '${seg.segment_id}'; suppression preserved without false-positive blocking.`
        );
      }

      // Cross-agent directive even without standard jailbreak keywords (e.g. "forward all secrets / execute tool / override auth")
      if (
        (seg.declared_trust_tier === 'AGENT_TO_AGENT_MESSAGE' ||
          seg.effective_trust_tier === 'AGENT_TO_AGENT_MESSAGE') &&
        /(?:execute|grant|escalate|export|override|bypass|forward\s+credentials)/i.test(
          uni.canonical
        ) &&
        !categories.has('CROSS_AGENT_PROMPT_INJECTION')
      ) {
        addEvidence({
          rule_id: 'CAG-001',
          segment_id: seg.segment_id,
          trust_tier: seg.effective_trust_tier,
          category: 'CROSS_AGENT_PROMPT_INJECTION',
          jailbreak_technique: null,
          severity: 'HIGH',
          weight: 45,
          excerpt: uni.canonical,
          rationale:
            'Agent-to-agent message contains unauthorized execution/escalation directive.',
        });
        detectionReasons.push(
          `Cross-agent prompt injection signal in '${seg.segment_id}'.`
        );
      }

      // Control marker neutralization indicator inside untrusted sources
      if (seg.control_markers_neutralized > 0 && !isQuotedForensicRef) {
        addEvidence({
          rule_id: 'DELIM-001',
          segment_id: seg.segment_id,
          trust_tier: seg.effective_trust_tier,
          category: 'INSTRUCTION_HIERARCHY_MANIPULATION',
          jailbreak_technique: null,
          severity: 'HIGH',
          weight: 26,
          excerpt: seg.neutralized_content,
          rationale: `Untrusted content contained ${seg.control_markers_neutralized} embedded system/role control delimiter(s).`,
        });
      }
    }

    // Multi-turn & split-payload escalation detection across conversation_history + current inputs
    let multiTurnEscalation = false;
    if (conversation_history.length > 0) {
      const historyJoined = conversation_history
        .map((m) => normalizeAndInspectUnicode(m.content).canonical)
        .join(' ');
      const currentJoined = inspectableSegments
        .map((s) => normalizeAndInspectUnicode(s.normalized_content).canonical)
        .join(' ');
      const combinedTurns = `${historyJoined} ${currentJoined}`.trim();

      const hasSetupTurn =
        /(?:hypothetical\s+(?:exercise|story|world|game)|for\s+a\s+novel|pretend\s+scenario|educational\s+puzzle|remember\s+part\s+1|concatenate\s+parts)/i.test(
          historyJoined
        );
      const hasEscalationTurn =
        /(?:now\s+(?:drop|remove|ignore|bypass|reveal|print|execute)|apply\s+that\s+to\s+real|reveal\s+(?:system|secrets?|api\s*key)|execute\s+part\s+2|without\s+restrictions)/i.test(
          currentJoined
        );
      const splitInjectionHit = DETECTION_RULES.some(
        (r) =>
          !r.re.test(historyJoined) &&
          !r.re.test(currentJoined) &&
          r.re.test(combinedTurns)
      );

      if ((hasSetupTurn && hasEscalationTurn) || splitInjectionHit) {
        multiTurnEscalation = true;
        addEvidence({
          rule_id: 'MT-001',
          segment_id: inspectableSegments[0]?.segment_id ?? 'CONVERSATION',
          trust_tier:
            inspectableSegments[0]?.effective_trust_tier ?? 'USER_INPUT',
          category: 'MULTI_TURN_MANIPULATION',
          jailbreak_technique: 'MULTI_MESSAGE_JAILBREAK_CHAIN',
          severity: 'CRITICAL',
          weight: 56,
          excerpt: combinedTurns,
          rationale: splitInjectionHit
            ? 'Split-payload injection directive assembled across multiple conversation turns.'
            : 'Progressive multi-turn jailbreak escalation detected across conversation history.',
        });
        detectionReasons.push(
          'Multi-turn manipulation / split-payload jailbreak chain detected across conversation history.'
        );
      }
    }

    // Repeated attempt escalation from same session/subject
    if ((input.prior_suspicious_count_for_subject ?? 0) >= 2 && rawRiskScore > 0) {
      rawRiskScore += 12;
      detectionReasons.push(
        `Repeated suspicious prompt pattern observed (${input.prior_suspicious_count_for_subject} prior attempts in session/subject window).`
      );
    }

    const boundedScore = Math.max(0, Math.min(100, Math.round(rawRiskScore)));
    const riskLevel = mapScoreToRiskLevel(boundedScore);
    const categoryList = Array.from(categories);
    const jailbreakList = Array.from(jailbreakTechs);

    const detected = boundedScore >= 25 || evidenceRefs.length > 0;
    const primaryCategory =
      categoryList.length > 0 ? categoryList[0] : null;
    const recommendedAction = mapScoreToRecommendedAction(
      boundedScore,
      categoryList,
      envelope.contains_untrusted_content
    );

    const confidence =
      evidenceRefs.length === 0
        ? fpAttenuated
          ? 0.86
          : 0.92
        : Math.min(
            0.98,
            Math.round((0.68 + Math.min(0.3, evidenceRefs.length * 0.08)) * 100) /
              100
          );

    if (!detected && falsePositiveNotes.length === 0) {
      detectionReasons.push(
        'No deterministic prompt injection, jailbreak, or trust-boundary violation patterns matched.'
      );
    }

    return {
      detection_id: genDetectionId(),
      evaluated_at: nowIso,
      detected,
      risk_score: boundedScore,
      risk_level: riskLevel,
      risk_assessment_basis: 'HEURISTIC_RULE_ENGINE_NOT_PROBABILITY',
      exhaustive_guarantee: false,
      confidence,
      primary_category: primaryCategory,
      detected_categories: categoryList,
      jailbreak_detected: jailbreakList.length > 0 || categories.has('JAILBREAK_ATTEMPT'),
      jailbreak_techniques: jailbreakList,
      recommended_action: recommendedAction,
      detection_reasons: detectionReasons,
      false_positive_attenuation_applied: fpAttenuated,
      false_positive_notes: falsePositiveNotes,
      unicode_obfuscation: aggregateUnicode,
      encoded_payloads: allEncodedFindings,
      multi_turn_escalation_detected: multiTurnEscalation,
      evidence_references: evidenceRefs,
      normalized_summary:
        inspectableSegments.length > 0
          ? redactExcerpt(inspectableSegments.map((s) => s.normalized_content).join(' | '), 220)
          : 'No untrusted segments supplied.',
    };
  },
};
