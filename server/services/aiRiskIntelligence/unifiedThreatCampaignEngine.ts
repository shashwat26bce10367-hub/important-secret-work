import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AttackCorrelationChain,
  AttackCorrelationPatternId,
  DeterministicEnforcementAction,
  ThreatCampaignCategory,
  ThreatCampaignGraphEdge,
  ThreatCampaignGraphNode,
  UnifiedThreatCampaign,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { UnifiedAttackCorrelationEngine } from './unifiedAttackCorrelationEngine.ts';
import type { SignalCollectionOptions } from './unifiedSecuritySignalCollector.ts';

export class UnifiedThreatCampaignEngine {
  /**
   * Maps an AttackCorrelationChain to one of the 9 mandatory ThreatCampaignCategory classifications.
   */
  static categorizeChain(chain: AttackCorrelationChain): ThreatCampaignCategory {
    const p: AttackCorrelationPatternId = chain.attackPattern;

    if (p === 'PATTERN_10_MULTI_AGENT_COORDINATED_ATTACK' || chain.involvedAgents.length > 1) {
      if (
        p === 'PATTERN_03_SUSPICIOUS_DELEGATION_TO_PRIVILEGE_ESCALATION' ||
        p === 'PATTERN_12_SIGNED_MESSAGE_TAMPERING_TO_DELEGATION_VIOLATION'
      ) {
        return 'SUSPICIOUS_DELEGATION_NETWORK';
      }
      return 'MULTI_AGENT_COORDINATED_ATTACK';
    }
    if (
      p === 'PATTERN_06_MODEL_CONFIG_TAMPERING_TO_UNSAFE_EXECUTION' ||
      p === 'PATTERN_07_PLUGIN_ESCALATION_TO_EXTERNAL_TRANSFER'
    ) {
      return 'MODEL_OR_PLUGIN_COMPROMISE_CAMPAIGN';
    }
    if (
      p === 'PATTERN_01_PROMPT_INJECTION_TO_UNAUTHORIZED_TOOL' ||
      p === 'PATTERN_04_RAG_POISONING_TO_MALICIOUS_TOOL_EXECUTION'
    ) {
      return 'TOOL_MISUSE_CAMPAIGN';
    }
    if (p === 'PATTERN_02_COMPROMISED_AGENT_TO_CONFIDENTIAL_ACCESS') {
      return 'DATA_EXFILTRATION_CAMPAIGN';
    }
    if (
      p === 'PATTERN_03_SUSPICIOUS_DELEGATION_TO_PRIVILEGE_ESCALATION' ||
      p === 'PATTERN_12_SIGNED_MESSAGE_TAMPERING_TO_DELEGATION_VIOLATION'
    ) {
      return 'SUSPICIOUS_DELEGATION_NETWORK';
    }
    if (p === 'PATTERN_11_REPEATED_AUTH_FAILURES_TO_SUSPICIOUS_ACTION') {
      return 'REPEATED_FAILED_ATTEMPTS';
    }
    if (p === 'PATTERN_09_DECOY_ACCESS_TO_SUSPICIOUS_CREDENTIAL_USAGE') {
      return 'REPEATED_RESOURCE_ATTACK';
    }
    if (chain.involvedModules.length >= 2) {
      return 'CROSS_MODULE_ATTACK_CHAIN';
    }
    return 'SINGLE_AGENT_ATTACK';
  }

  /**
   * Builds a causal graph representation (nodes + edges) of an attack correlation chain.
   */
  static buildCampaignGraph(chain: AttackCorrelationChain): {
    nodes: ThreatCampaignGraphNode[];
    edges: ThreatCampaignGraphEdge[];
  } {
    const nodes: ThreatCampaignGraphNode[] = [];
    const edges: ThreatCampaignGraphEdge[] = [];
    const nodeIds = new Set<string>();

    const addNode = (node: ThreatCampaignGraphNode) => {
      if (nodeIds.has(node.nodeId)) return;
      nodeIds.add(node.nodeId);
      nodes.push(node);
    };

    // 1. Agent nodes
    for (const agentId of chain.involvedAgents) {
      addNode({
        nodeId: `NODE-AGENT-${agentId}`,
        nodeType: 'AGENT',
        label: `Agent ${agentId}`,
        severity: 'HIGH',
        provenance: chain.provenance,
        metadata: { agentId },
      });
    }

    // 2. Module nodes
    for (const mod of chain.involvedModules) {
      addNode({
        nodeId: `NODE-MOD-${mod}`,
        nodeType: 'MODULE',
        label: mod,
        severity: 'INFO',
        provenance: chain.provenance,
        metadata: { module: mod },
      });
    }

    // 3. Event, Resource, and Evidence nodes
    for (const ev of chain.orderedEvents) {
      const evNodeId = `NODE-EVT-${ev.eventId}`;
      addNode({
        nodeId: evNodeId,
        nodeType: 'EVENT',
        label: `${ev.sourceModule}: ${ev.observedAction}`,
        severity: ev.severity,
        provenance: ev.provenance,
        metadata: {
          eventId: ev.eventId,
          timestamp: ev.timestamp,
          policyDecision: ev.policyDecision,
          executionOutcome: ev.executionOutcome,
        },
      });

      if (ev.agentId) {
        edges.push({
          edgeId: `EDGE-INIT-${ev.agentId}-${ev.eventId}`,
          fromNodeId: `NODE-AGENT-${ev.agentId}`,
          toNodeId: evNodeId,
          relationship: 'INITIATED_EVENT',
          causal: true,
          label: 'initiated',
        });
      }

      edges.push({
        edgeId: `EDGE-MOD-${ev.eventId}-${ev.sourceModule}`,
        fromNodeId: evNodeId,
        toNodeId: `NODE-MOD-${ev.sourceModule}`,
        relationship: 'DETECTED_BY_MODULE',
        causal: false,
        label: 'detected by',
      });

      if (ev.targetResource) {
        const resNodeId = `NODE-RES-${ev.targetResource}`;
        addNode({
          nodeId: resNodeId,
          nodeType: 'RESOURCE',
          label: ev.targetResource,
          severity: ev.severity,
          provenance: ev.provenance,
          metadata: { resource: ev.targetResource },
        });
        edges.push({
          edgeId: `EDGE-RES-${ev.eventId}-${ev.targetResource}`,
          fromNodeId: evNodeId,
          toNodeId: resNodeId,
          relationship: 'TARGETED_RESOURCE',
          causal: true,
          label: 'targeted',
        });
      }

      const evRef =
        ev.evidenceReferences.oracleEvidenceId ??
        ev.evidenceReferences.auditRecordId ??
        ev.evidenceReferences.proofLoopVerificationId;
      if (evRef) {
        const refNodeId = `NODE-EVID-${evRef}`;
        addNode({
          nodeId: refNodeId,
          nodeType: 'EVIDENCE',
          label: `Evidence ${evRef}`,
          severity: 'INFO',
          provenance: ev.provenance,
          metadata: { evidenceId: evRef },
        });
        edges.push({
          edgeId: `EDGE-EVID-${ev.eventId}-${evRef}`,
          fromNodeId: evNodeId,
          toNodeId: refNodeId,
          relationship: 'SUPPORTED_BY_EVIDENCE',
          causal: false,
          label: 'supported by',
        });
      }
    }

    // 4. Causal event-to-event edges
    for (const link of chain.causalLinks) {
      edges.push({
        edgeId: `EDGE-CAUSAL-${link.fromEventId}-${link.toEventId}`,
        fromNodeId: `NODE-EVT-${link.fromEventId}`,
        toNodeId: `NODE-EVT-${link.toEventId}`,
        relationship:
          link.linkBasis === 'DELEGATION_LINEAGE'
            ? 'DELEGATED_TO_AGENT'
            : link.linkBasis === 'CROSS_AGENT_MESSAGE_HANDOFF'
            ? 'COMMUNICATED_WITH_AGENT'
            : 'CAUSALLY_TRIGGERED',
        causal: true,
        label: link.linkBasis,
      });
    }

    return { nodes, edges };
  }

  /**
   * Builds and synchronizes threat campaigns in `store.aiRiskCampaigns`.
   */
  static buildCampaigns(
    store: TrustFabricStore,
    options: SignalCollectionOptions = {},
  ): UnifiedThreatCampaign[] {
    const corrResult = UnifiedAttackCorrelationEngine.correlateAttacks(store, options);
    const existingById = new Map(store.aiRiskCampaigns.map((c) => [c.campaignId, c]));

    const campaigns: UnifiedThreatCampaign[] = corrResult.chains.map((chain) => {
      const existing = existingById.get(chain.campaignId);
      const category = this.categorizeChain(chain);
      const targetResources = Array.from(
        new Set(
          chain.orderedEvents
            .map((e) => e.targetResource)
            .filter((r): r is string => Boolean(r)),
        ),
      );
      const hasCritical = chain.orderedEvents.some((e) => e.severity === 'CRITICAL');
      const hasHigh = chain.orderedEvents.some((e) => e.severity === 'HIGH');
      const severity: UnifiedThreatCampaign['severity'] = hasCritical
        ? 'CRITICAL'
        : hasHigh
        ? 'HIGH'
        : 'MEDIUM';

      // Check if all involved agents are already contained or suspended
      const allContained =
        chain.involvedAgents.length > 0 &&
        chain.involvedAgents.every((agentId) => {
          const ag = store.agents.find((a) => a.id === agentId);
          const hasContainment = store.phantomContainmentActions.some(
            (c) => c.agent_id === agentId && c.action_type === 'CONTAIN',
          );
          return ag?.status === 'SUSPENDED' || hasContainment;
        });

      const status: UnifiedThreatCampaign['status'] =
        existing?.status ??
        (chain.correlationStatus === 'INSUFFICIENT_CORRELATION_EVIDENCE'
          ? 'INSUFFICIENT_EVIDENCE'
          : allContained
          ? 'CONTAINED'
          : 'ACTIVE');

      const recommendedEnforcement: DeterministicEnforcementAction =
        severity === 'CRITICAL'
          ? 'CONTAIN'
          : severity === 'HIGH'
          ? 'REQUIRE_DUAL_APPROVAL'
          : 'REQUIRE_REVIEW';

      return {
        campaignId: chain.campaignId,
        correlationId: chain.correlationId,
        title: chain.attackPatternTitle,
        category,
        attackPattern: chain.attackPattern,
        status,
        severity,
        involvedAgents: chain.involvedAgents,
        targetResources,
        involvedModules: chain.involvedModules,
        orderedEvents: chain.orderedEvents,
        causalLinks: chain.causalLinks,
        graph: this.buildCampaignGraph(chain),
        firstObservedAt: chain.firstObservedAt,
        lastObservedAt: chain.lastObservedAt,
        confidence: chain.confidence,
        provenance: chain.provenance,
        synthetic: chain.synthetic,
        verificationStatus: chain.verificationStatus,
        evidenceReferences: chain.evidenceReferences,
        recommendedEnforcement,
        investigationNotes: existing?.investigationNotes ?? [],
      };
    });

    // Update store.aiRiskCampaigns when unfiltered or merge by campaignId
    for (const camp of campaigns) {
      const idx = store.aiRiskCampaigns.findIndex((c) => c.campaignId === camp.campaignId);
      if (idx >= 0) {
        store.aiRiskCampaigns[idx] = camp;
      } else {
        store.aiRiskCampaigns.push(camp);
      }
    }

    return campaigns;
  }

  /**
   * Records an authoritative investigation note / status transition on a threat campaign.
   */
  static investigateCampaign(
    store: TrustFabricStore,
    campaignId: string,
    input: {
      investigatorNotes?: string;
      statusTransition?: 'ACTIVE' | 'INVESTIGATING' | 'CONTAINED' | 'MITIGATED';
    },
    actor: string,
  ): UnifiedThreatCampaign | null {
    // Ensure campaigns are up to date
    this.buildCampaigns(store, { includeSynthetic: true });
    const campaign = store.aiRiskCampaigns.find((c) => c.campaignId === campaignId);
    if (!campaign) return null;

    if (input.statusTransition) {
      campaign.status = input.statusTransition;
    } else if (campaign.status === 'ACTIVE') {
      campaign.status = 'INVESTIGATING';
    }

    const noteSummary =
      input.investigatorNotes?.trim() ||
      `Campaign ${campaignId} marked ${campaign.status} by investigator ${actor}.`;

    const primaryAgentId = campaign.involvedAgents[0] ?? 'UNATTRIBUTED_AGENT';
    let auditRecordId = `AUDIT-UNAVAILABLE-${Date.now()}`;
    if (store.auditRecordingAvailable) {
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: campaign.campaignId,
        event_type: 'STAGE_7F_THREAT_CAMPAIGN_INVESTIGATED',
        agent_id: primaryAgentId,
        agent_name: primaryAgentId,
        resource_name: campaign.targetResources[0] ?? 'CAMPAIGN_GRAPH',
        decision: 'ALLOW',
        severity: campaign.severity === 'CRITICAL' ? 'CRITICAL' : 'WARNING',
        policy_id: store.aiRiskEnforcementPolicy.policyId,
        summary: `Investigated Stage 7F Campaign ${campaign.campaignId}: ${noteSummary}`,
        payload: {
          campaignId: campaign.campaignId,
          status: campaign.status,
          investigator: actor,
          noteSummary,
        },
      });
      auditRecordId = auditRec.id;
    }

    const noteId = `NOTE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    campaign.investigationNotes.push({
      noteId,
      investigator: actor,
      summary: noteSummary,
      recordedAt: new Date().toISOString(),
      auditRecordId,
    });

    if (store.oracleZeroRecordingAvailable) {
      const digest = crypto
        .createHash('sha256')
        .update(JSON.stringify({ campaignId: campaign.campaignId, noteId, noteSummary }))
        .digest('hex');
      OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'SECURITY_INCIDENT',
        source_module: 'ORACLE_ZERO',
        source_record_id: campaign.campaignId,
        request_id: campaign.campaignId,
        agent_id: primaryAgentId,
        resource_id: campaign.targetResources[0] ?? 'CAMPAIGN_GRAPH',
        source_digest: digest,
        decision: 'ALLOW',
        severity: campaign.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
        audit_record_id: store.auditRecordingAvailable ? auditRecordId : null,
        summary: `Stage 7F Campaign Investigation ${campaign.campaignId}: ${noteSummary}`,
        metadata: {
          campaignId: campaign.campaignId,
          status: campaign.status,
          noteId,
        },
        is_synthetic_demo: campaign.synthetic,
        actor_reference: actor,
      });
    }

    return campaign;
  }
}
