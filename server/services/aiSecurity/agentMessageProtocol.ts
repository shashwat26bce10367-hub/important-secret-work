import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentMessageEnvelope,
  AgentMessageType,
} from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { AgentCryptographicIdentityService } from './agentCryptographicIdentity.ts';

export const SUPPORTED_A2A_PROTOCOL_VERSION = 'tf-a2a-v1' as const;
export const MAX_A2A_PAYLOAD_BYTES = 32_768;
export const MAX_A2A_MESSAGE_TTL_SECONDS = 3600;
export const MAX_A2A_CLOCK_SKEW_MS = 30_000;

export interface EnvelopeSigningInput {
  message_id: string;
  protocol_version: 'tf-a2a-v1';
  sender_agent_id: string;
  receiver_agent_id: string;
  sender_key_id: string;
  message_type: AgentMessageType;
  issued_at: string;
  expires_at: string;
  nonce: string;
  correlation_id: string;
  delegation_id: string | null;
  content_type: 'application/json';
  content_digest: string;
}

export interface EnvelopeVerificationResult {
  valid: boolean;
  signature_valid: boolean;
  digest_valid: boolean;
  key_valid: boolean;
  sender_active: boolean;
  receiver_active: boolean;
  credential_valid: boolean;
  envelope_digest: string;
  error_code:
    | null
    | 'UNSUPPORTED_PROTOCOL_VERSION'
    | 'PAYLOAD_TOO_LARGE'
    | 'INVALID_TIMESTAMPS'
    | 'CONTENT_DIGEST_MISMATCH'
    | 'UNKNOWN_SENDER_AGENT'
    | 'SENDER_AGENT_INACTIVE'
    | 'UNKNOWN_RECEIVER_AGENT'
    | 'RECEIVER_AGENT_INACTIVE'
    | 'SENDER_CREDENTIAL_INVALID'
    | 'KEY_NOT_FOUND'
    | 'KEY_OWNERSHIP_MISMATCH'
    | 'KEY_REVOKED'
    | 'KEY_EXPIRED'
    | 'KEY_ROTATED'
    | 'SIGNATURE_INVALID';
  reason: string;
}

export function buildCanonicalEnvelopeSigningInput(
  envelope: Omit<AgentMessageEnvelope, 'signature'>
): EnvelopeSigningInput {
  return {
    message_id: envelope.message_id,
    protocol_version: envelope.protocol_version,
    sender_agent_id: envelope.sender_agent_id,
    receiver_agent_id: envelope.receiver_agent_id,
    sender_key_id: envelope.sender_key_id,
    message_type: envelope.message_type,
    issued_at: envelope.issued_at,
    expires_at: envelope.expires_at,
    nonce: envelope.nonce,
    correlation_id: envelope.correlation_id,
    delegation_id: envelope.delegation_id ?? null,
    content_type: envelope.content_type,
    content_digest: envelope.content_digest,
  };
}

export function computeContentDigest(payload: Record<string, unknown>): string {
  return sha256Hex(canonicalJsonStringify(payload));
}

export function computeEnvelopeDigest(envelope: AgentMessageEnvelope): string {
  return sha256Hex(
    canonicalJsonStringify({
      ...buildCanonicalEnvelopeSigningInput(envelope),
      signature: envelope.signature,
    })
  );
}

export const AgentMessageProtocol = {
  /**
   * Builds and signs a canonical tf-a2a-v1 envelope using the sender agent's ACTIVE backend Ed25519 private key.
   */
  createSignedEnvelope(
    store: TrustFabricStore,
    input: {
      sender_agent_id: string;
      receiver_agent_id: string;
      message_type: AgentMessageType;
      payload: Record<string, unknown>;
      delegation_id?: string | null;
      correlation_id?: string;
      ttl_seconds?: number;
      issued_at?: string;
      expires_at?: string;
      message_id?: string;
      nonce?: string;
    }
  ): AgentMessageEnvelope {
    const payloadJson = canonicalJsonStringify(input.payload);
    if (Buffer.byteLength(payloadJson, 'utf8') > MAX_A2A_PAYLOAD_BYTES) {
      throw new Error(
        `Payload exceeds maximum ${MAX_A2A_PAYLOAD_BYTES} bytes.`
      );
    }

    const nowMs = Date.now();
    const issuedAt = input.issued_at ?? new Date(nowMs).toISOString();
    const ttlSeconds = Math.max(
      1,
      Math.min(MAX_A2A_MESSAGE_TTL_SECONDS, input.ttl_seconds ?? 300)
    );
    const expiresAt =
      input.expires_at ?? new Date(nowMs + ttlSeconds * 1000).toISOString();

    const messageId =
      input.message_id ??
      `MSG-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    const correlationId =
      input.correlation_id ??
      `COR-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
    const nonce =
      input.nonce ?? crypto.randomBytes(16).toString('base64url');
    const contentDigest = computeContentDigest(input.payload);

    // Ensure key exists first so sender_key_id is bound inside signed canonical header
    const ensured = AgentCryptographicIdentityService.ensureAgentIdentity(
      store,
      input.sender_agent_id,
      'system-message-signer'
    );
    if (!ensured) {
      throw new Error(
        `Unable to resolve active cryptographic identity for sender '${input.sender_agent_id}'.`
      );
    }

    const unsigned: Omit<AgentMessageEnvelope, 'signature'> = {
      message_id: messageId,
      protocol_version: SUPPORTED_A2A_PROTOCOL_VERSION,
      sender_agent_id: input.sender_agent_id,
      receiver_agent_id: input.receiver_agent_id,
      sender_key_id: ensured.key_id,
      message_type: input.message_type,
      issued_at: issuedAt,
      expires_at: expiresAt,
      nonce,
      correlation_id: correlationId,
      delegation_id: input.delegation_id ?? null,
      content_type: 'application/json',
      content_digest: contentDigest,
      payload: input.payload,
    };

    const signingBytes = Buffer.from(
      canonicalJsonStringify(buildCanonicalEnvelopeSigningInput(unsigned)),
      'utf8'
    );

    const { key_id, signature_base64 } =
      AgentCryptographicIdentityService.signCanonicalBytesWithAgentKey(
        store,
        input.sender_agent_id,
        signingBytes
      );

    if (key_id !== unsigned.sender_key_id) {
      unsigned.sender_key_id = key_id;
    }

    return {
      ...unsigned,
      signature: signature_base64,
    };
  },

  /**
   * Performs full fail-closed cryptographic & structural envelope verification.
   */
  verifyEnvelope(
    store: TrustFabricStore,
    envelope: AgentMessageEnvelope,
    nowMs = Date.now()
  ): EnvelopeVerificationResult {
    const envelopeDigest = computeEnvelopeDigest(envelope);

    if (envelope.protocol_version !== SUPPORTED_A2A_PROTOCOL_VERSION) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: false,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'UNSUPPORTED_PROTOCOL_VERSION',
        reason: `Unsupported A2A protocol version '${String(envelope.protocol_version)}'.`,
      };
    }

    const payloadBytes = Buffer.byteLength(
      canonicalJsonStringify(envelope.payload),
      'utf8'
    );
    if (payloadBytes > MAX_A2A_PAYLOAD_BYTES) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: false,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'PAYLOAD_TOO_LARGE',
        reason: `Payload size (${payloadBytes} bytes) exceeds ${MAX_A2A_PAYLOAD_BYTES} byte limit.`,
      };
    }

    const issuedMs = Date.parse(envelope.issued_at);
    const expiresMs = Date.parse(envelope.expires_at);
    if (
      !Number.isFinite(issuedMs) ||
      !Number.isFinite(expiresMs) ||
      expiresMs <= issuedMs ||
      expiresMs - issuedMs > MAX_A2A_MESSAGE_TTL_SECONDS * 1000
    ) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: false,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'INVALID_TIMESTAMPS',
        reason: 'Envelope issued_at/expires_at timestamps or TTL window are invalid.',
      };
    }

    // Recompute payload SHA-256 independently
    const recomputedContentDigest = computeContentDigest(envelope.payload);
    const digestMatches = recomputedContentDigest === envelope.content_digest;
    if (!digestMatches) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: false,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'CONTENT_DIGEST_MISMATCH',
        reason: 'Envelope payload does not match canonical SHA-256 content_digest (tampering detected).',
      };
    }

    const senderAgent = IdentityService.getAgent(
      store,
      envelope.sender_agent_id
    );
    if (!senderAgent) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'UNKNOWN_SENDER_AGENT',
        reason: `Claimed sender agent '${envelope.sender_agent_id}' is not registered.`,
      };
    }
    if (senderAgent.status !== 'ACTIVE') {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: false,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'SENDER_AGENT_INACTIVE',
        reason: `Sender agent '${envelope.sender_agent_id}' is ${senderAgent.status} (suspended/revoked).`,
      };
    }

    const receiverAgent = IdentityService.getAgent(
      store,
      envelope.receiver_agent_id
    );
    if (!receiverAgent) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'UNKNOWN_RECEIVER_AGENT',
        reason: `Receiver agent '${envelope.receiver_agent_id}' is not registered.`,
      };
    }
    if (receiverAgent.status !== 'ACTIVE') {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: false,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'RECEIVER_AGENT_INACTIVE',
        reason: `Receiver agent '${envelope.receiver_agent_id}' is ${receiverAgent.status}.`,
      };
    }

    const credCheck =
      AgentCryptographicIdentityService.hasValidDelegateZeroCredential(
        store,
        envelope.sender_agent_id,
        nowMs
      );
    if (!credCheck.valid) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: false,
        envelope_digest: envelopeDigest,
        error_code: 'SENDER_CREDENTIAL_INVALID',
        reason: credCheck.reason,
      };
    }

    const keyRecord = AgentCryptographicIdentityService.getKeyRecord(
      store,
      envelope.sender_key_id
    );
    if (!keyRecord) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_NOT_FOUND',
        reason: `Sender cryptographic key '${envelope.sender_key_id}' was not found.`,
      };
    }

    if (keyRecord.agent_id !== envelope.sender_agent_id) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_OWNERSHIP_MISMATCH',
        reason: `Sender key '${envelope.sender_key_id}' belongs to '${keyRecord.agent_id}', not claimed sender '${envelope.sender_agent_id}' (impersonation blocked).`,
      };
    }

    if (keyRecord.status === 'REVOKED') {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_REVOKED',
        reason: `Sender key '${envelope.sender_key_id}' is REVOKED (${keyRecord.revocation_reason ?? 'revoked'}).`,
      };
    }
    if (keyRecord.status === 'EXPIRED') {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_EXPIRED',
        reason: `Sender key '${envelope.sender_key_id}' has EXPIRED.`,
      };
    }
    if (keyRecord.status === 'ROTATED') {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_ROTATED',
        reason: `Sender key '${envelope.sender_key_id}' has been ROTATED and superseded.`,
      };
    }

    const publicKeyObj = AgentCryptographicIdentityService.getPublicKeyObject(
      store,
      keyRecord.key_id
    );
    if (!publicKeyObj) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: false,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'KEY_NOT_FOUND',
        reason: `Public key material for '${keyRecord.key_id}' is unavailable.`,
      };
    }

    let signatureValid = false;
    try {
      const signingBytes = Buffer.from(
        canonicalJsonStringify(buildCanonicalEnvelopeSigningInput(envelope)),
        'utf8'
      );
      const sigBytes = Buffer.from(envelope.signature, 'base64');
      if (sigBytes.length === 64) {
        signatureValid = crypto.verify(null, signingBytes, publicKeyObj, sigBytes);
      }
    } catch {
      signatureValid = false;
    }

    if (!signatureValid) {
      return {
        valid: false,
        signature_valid: false,
        digest_valid: true,
        key_valid: true,
        sender_active: true,
        receiver_active: true,
        credential_valid: true,
        envelope_digest: envelopeDigest,
        error_code: 'SIGNATURE_INVALID',
        reason: `Ed25519 signature verification failed for key '${envelope.sender_key_id}'.`,
      };
    }

    return {
      valid: true,
      signature_valid: true,
      digest_valid: true,
      key_valid: true,
      sender_active: true,
      receiver_active: true,
      credential_valid: true,
      envelope_digest: envelopeDigest,
      error_code: null,
      reason: 'Ed25519 signature, canonical content_digest, key ownership, and agent credential verified.',
    };
  },
};
