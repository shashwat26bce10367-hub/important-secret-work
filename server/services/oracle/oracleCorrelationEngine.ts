import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleCorrelationGraph,
  OracleEvidenceRecord,
  OracleGraphEdge,
  OracleGraphNode,
  OracleSourceModule,
} from '../../types.ts';

export interface OracleGraphFilter {
  agent_id?: string | null;
  request_id?: string | null;
  resource_id?: string | null;
  incident_id?: string | null;
  evidence_id?: string | null;
  max_evidence?: number;
}

export const OracleCorrelationEngine = {
  /**
   * Constructs a real-record-backed Evidence Correlation Graph linking Agents, Requests,
   * Resources, Gateway Decisions, Threat Incidents, PROOFLOOP Verifications, Audit Entries,
   * and ORACLE ZERO Evidence records. Never invents synthetic links.
   */
  buildCorrelationGraph(
    store: TrustFabricStore,
    evidenceSubset?: OracleEvidenceRecord[],
    filter: OracleGraphFilter = {}
  ): OracleCorrelationGraph {
    const maxEvidence = Math.min(Math.max(1, filter.max_evidence ?? 60), 150);
    const baseEvidence = (
      evidenceSubset ??
      store.oracleEvidence.filter((e) => {
        if (filter.agent_id && e.agent_id !== filter.agent_id) return false;
        if (filter.request_id && e.request_id !== filter.request_id) return false;
        if (filter.resource_id && e.resource_id !== filter.resource_id) return false;
        if (filter.incident_id && e.incident_id !== filter.incident_id) return false;
        if (filter.evidence_id && e.evidence_id !== filter.evidence_id) return false;
        return true;
      })
    ).slice(-maxEvidence);

    const nodesMap = new Map<string, OracleGraphNode>();
    const edgesMap = new Map<string, OracleGraphEdge>();

    const addNode = (node: OracleGraphNode) => {
      if (!nodesMap.has(node.id)) {
        nodesMap.set(node.id, node);
      }
    };

    const addEdge = (
      source: string,
      target: string,
      relationship: string,
      verified: boolean
    ) => {
      if (!nodesMap.has(source) || !nodesMap.has(target) || source === target) return;
      const id = `${source}->${relationship}->${target}`;
      if (!edgesMap.has(id)) {
        edgesMap.set(id, { id, source, target, relationship, verified });
      }
    };

    for (const ev of baseEvidence) {
      const evNodeId = `EVIDENCE:${ev.evidence_id}`;
      addNode({
        id: evNodeId,
        node_type: 'ORACLE_EVIDENCE',
        label: ev.evidence_id,
        subtitle: `${ev.evidence_type} · ${ev.source_module}`,
        source_module: ev.source_module,
        record_id: ev.evidence_id,
        status: ev.integrity_status,
        severity: ev.severity,
        timestamp: ev.event_timestamp,
        is_synthetic_demo: ev.is_synthetic_demo,
        evidence_id: ev.evidence_id,
      });

      // Agent node (backed by real agent record or claimed ID)
      let agentNodeId: string | null = null;
      if (ev.agent_id) {
        const realAgent = store.agents.find((a) => a.id === ev.agent_id);
        agentNodeId = `AGENT:${ev.agent_id}`;
        addNode({
          id: agentNodeId,
          node_type: 'AGENT',
          label: realAgent ? realAgent.name : ev.agent_id,
          subtitle: realAgent
            ? `${realAgent.id} · ${realAgent.status}`
            : `${ev.agent_id} · UNREGISTERED`,
          source_module: 'DELEGATE_ZERO',
          record_id: ev.agent_id,
          status: realAgent ? realAgent.status : 'UNKNOWN',
          severity: realAgent?.status === 'ACTIVE' ? 'INFO' : 'HIGH',
          timestamp: realAgent?.created_at ?? null,
          is_synthetic_demo: ev.is_synthetic_demo,
          evidence_id: ev.evidence_id,
        });
      }

      // Resource node (backed by real resource or decoy record)
      let resourceNodeId: string | null = null;
      if (ev.resource_id) {
        const realRes = store.resources.find(
          (r) => r.code === ev.resource_id || r.id === ev.resource_id
        );
        const realDecoy = store.decoys.find(
          (d) => d.resource_code === ev.resource_id || d.decoy_id === ev.resource_id
        );
        resourceNodeId = `RESOURCE:${ev.resource_id}`;
        addNode({
          id: resourceNodeId,
          node_type: 'RESOURCE',
          label: realRes?.name ?? realDecoy?.decoy_name ?? ev.resource_id,
          subtitle: realDecoy
            ? `DECOY CANARY · ${realDecoy.resource_code}`
            : realRes
            ? `${realRes.classification} · ${realRes.code}`
            : ev.resource_id,
          source_module: realDecoy ? 'PHANTOMNET' : 'DATASHADOW',
          record_id: ev.resource_id,
          status: realDecoy ? 'DECOY_TRAP' : realRes?.classification ?? 'UNKNOWN',
          severity: realDecoy
            ? 'CRITICAL'
            : realRes?.classification === 'CONFIDENTIAL'
            ? 'HIGH'
            : 'INFO',
          timestamp: null,
          is_synthetic_demo: ev.is_synthetic_demo,
          evidence_id: ev.evidence_id,
        });
      }

      // Request + Gateway Decision nodes (only when backed by actual request record)
      let requestNodeId: string | null = null;
      let decisionNodeId: string | null = null;
      if (ev.request_id) {
        const realReq = store.accessRequests.find((r) => r.request_id === ev.request_id);
        const realExport = store.ingestExports.find((x) => x.request_id === ev.request_id);
        requestNodeId = `REQUEST:${ev.request_id}`;
        addNode({
          id: requestNodeId,
          node_type: 'REQUEST',
          label: ev.request_id,
          subtitle: realReq
            ? `${realReq.action.toUpperCase()} ${realReq.resource_code}`
            : realExport
            ? `EXPORT → ${realExport.destination_id}`
            : `Correlated Request`,
          source_module: realExport && !realReq ? 'SECURE_DATA_RECEIVER' : 'SECURITY_GATEWAY',
          record_id: ev.request_id,
          status: realReq?.decision ?? realExport?.decision ?? ev.decision ?? 'RECORDED',
          severity:
            (realReq?.decision ?? realExport?.decision ?? ev.decision) === 'DENY'
              ? 'HIGH'
              : 'INFO',
          timestamp: realReq?.created_at ?? realExport?.created_at ?? ev.event_timestamp,
          is_synthetic_demo: ev.is_synthetic_demo,
          evidence_id: ev.evidence_id,
        });

        const decisionVal = realReq?.decision ?? realExport?.decision ?? ev.decision;
        if (decisionVal) {
          decisionNodeId = `DECISION:${ev.request_id}`;
          addNode({
            id: decisionNodeId,
            node_type: 'GATEWAY_DECISION',
            label: `Decision: ${decisionVal}`,
            subtitle: realReq?.reason?.slice(0, 72) ?? realExport?.reason?.slice(0, 72) ?? ev.summary.slice(0, 72),
            source_module: realExport && !realReq ? 'SECURE_DATA_RECEIVER' : 'SECURITY_GATEWAY',
            record_id: ev.request_id,
            status: decisionVal,
            severity: decisionVal === 'DENY' ? 'HIGH' : 'INFO',
            timestamp: realReq?.created_at ?? realExport?.created_at ?? ev.event_timestamp,
            is_synthetic_demo: ev.is_synthetic_demo,
            evidence_id: ev.evidence_id,
          });
          addEdge(requestNodeId, decisionNodeId, 'EVALUATED_AS', true);
          addEdge(decisionNodeId, evNodeId, 'INDEXED_IN', ev.integrity_status === 'INTACT');
        }

        if (agentNodeId) {
          addEdge(agentNodeId, requestNodeId, 'INITIATED', true);
        }
        if (resourceNodeId) {
          addEdge(requestNodeId, resourceNodeId, 'TARGETED', true);
        }
        addEdge(requestNodeId, evNodeId, 'EVIDENCED_BY', ev.integrity_status === 'INTACT');
      } else {
        if (agentNodeId) {
          addEdge(agentNodeId, evNodeId, 'INVOLVED_IN', ev.integrity_status === 'INTACT');
        }
        if (resourceNodeId) {
          addEdge(evNodeId, resourceNodeId, 'REFERENCES_RESOURCE', true);
        }
      }

      // Threat Incident node (only when backed by actual PHANTOMNET incident)
      const incidentId =
        ev.incident_id ??
        (ev.request_id
          ? store.phantomIncidents.find((i) =>
              i.related_request_ids.includes(ev.request_id!)
            )?.incident_id ?? null
          : null);
      if (incidentId) {
        const realInc = store.phantomIncidents.find((i) => i.incident_id === incidentId);
        if (realInc) {
          const incNodeId = `INCIDENT:${realInc.incident_id}`;
          addNode({
            id: incNodeId,
            node_type: 'THREAT_INCIDENT',
            label: realInc.incident_id,
            subtitle: `${realInc.severity} · ${realInc.title.slice(0, 52)}`,
            source_module: 'PHANTOMNET',
            record_id: realInc.incident_id,
            status: realInc.status,
            severity:
              realInc.severity === 'CRITICAL'
                ? 'CRITICAL'
                : realInc.severity === 'HIGH'
                ? 'HIGH'
                : 'MEDIUM',
            timestamp: realInc.created_at,
            is_synthetic_demo: ev.is_synthetic_demo,
            evidence_id: ev.evidence_id,
          });
          if (requestNodeId) {
            addEdge(requestNodeId, incNodeId, 'TRIGGERED_INCIDENT', true);
          } else if (agentNodeId) {
            addEdge(agentNodeId, incNodeId, 'ATTRIBUTED_INCIDENT', true);
          }
          addEdge(incNodeId, evNodeId, 'CORRELATED_TO', ev.integrity_status === 'INTACT');
        }
      }

      // PROOFLOOP Verification node (only when backed by real PROOFLOOP record)
      const plRecord =
        (ev.proofloop_verification_id
          ? store.proofLoopRecords.find(
              (r) => r.verification_id === ev.proofloop_verification_id
            )
          : null) ??
        (ev.request_id
          ? store.proofLoopRecords.find((r) => r.request_id === ev.request_id)
          : null) ??
        null;
      if (plRecord) {
        const plNodeId = `PROOFLOOP:${plRecord.verification_id}`;
        addNode({
          id: plNodeId,
          node_type: 'PROOFLOOP_VERIFICATION',
          label: plRecord.verification_id,
          subtitle: `PROOFLOOP · ${plRecord.verification_status}`,
          source_module: 'PROOFLOOP',
          record_id: plRecord.verification_id,
          status: plRecord.verification_status,
          severity:
            plRecord.verification_status === 'VERIFIED'
              ? 'INFO'
              : plRecord.verification_status === 'INTEGRITY_ERROR'
              ? 'CRITICAL'
              : 'HIGH',
          timestamp: plRecord.verification_timestamp,
          is_synthetic_demo: plRecord.is_demo_data,
          evidence_id: ev.evidence_id,
        });
        if (decisionNodeId) {
          addEdge(
            decisionNodeId,
            plNodeId,
            'VERIFIED_BY',
            plRecord.verification_status === 'VERIFIED'
          );
        } else if (requestNodeId) {
          addEdge(
            requestNodeId,
            plNodeId,
            'VERIFIED_BY',
            plRecord.verification_status === 'VERIFIED'
          );
        }
        addEdge(
          plNodeId,
          evNodeId,
          'ATTESTED_IN',
          plRecord.verification_status === 'VERIFIED'
        );
      }

      // Audit Entry node (only when backed by real AuditService record)
      const auditRec =
        (ev.audit_record_id
          ? store.auditRecords.find((a) => a.id === ev.audit_record_id)
          : null) ??
        (ev.request_id
          ? store.auditRecords.find((a) => a.request_id === ev.request_id)
          : null) ??
        null;
      if (auditRec) {
        const auditNodeId = `AUDIT:${auditRec.id}`;
        addNode({
          id: auditNodeId,
          node_type: 'AUDIT_ENTRY',
          label: auditRec.id,
          subtitle: `${auditRec.event_type} · ${auditRec.sha256_hash.slice(0, 10)}...`,
          source_module: 'ORACLE_ZERO' as OracleSourceModule,
          record_id: auditRec.id,
          status: auditRec.decision,
          severity:
            auditRec.severity === 'CRITICAL'
              ? 'CRITICAL'
              : auditRec.severity === 'WARNING'
              ? 'HIGH'
              : 'INFO',
          timestamp: auditRec.created_at,
          is_synthetic_demo: ev.is_synthetic_demo,
          evidence_id: ev.evidence_id,
        });
        if (decisionNodeId) {
          addEdge(decisionNodeId, auditNodeId, 'AUDITED_BY', true);
        }
        addEdge(auditNodeId, evNodeId, 'LINKED_TO', ev.integrity_status === 'INTACT');
      }
    }

    const nodes = Array.from(nodesMap.values());
    const edges = Array.from(edgesMap.values());
    const syntheticCount = nodes.filter((n) => n.is_synthetic_demo).length;

    return {
      generated_at: new Date().toISOString(),
      filter_applied: {
        agent_id: filter.agent_id ?? null,
        request_id: filter.request_id ?? null,
        resource_id: filter.resource_id ?? null,
        incident_id: filter.incident_id ?? null,
        evidence_id: filter.evidence_id ?? null,
      },
      nodes,
      edges,
      total_nodes: nodes.length,
      total_edges: edges.length,
      synthetic_node_count: syntheticCount,
      live_node_count: nodes.length - syntheticCount,
    };
  },
};
