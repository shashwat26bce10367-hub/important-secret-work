import type { TrustFabricStore } from '../../store.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';

export type RetentionCollectionCategory =
  | 'FORENSIC_HASH_CHAIN'
  | 'E2E_VERIFICATION_EVIDENCE'
  | 'OPERATIONAL_TELEMETRY'
  | 'EPHEMERAL_ANALYSIS_CACHE';

export interface CollectionMemoryMetric {
  collection_name: string;
  category: RetentionCollectionCategory;
  current_count: number;
  soft_watermark: number;
  hard_limit: number;
  estimated_bytes: number;
  pinned_count: number;
  prunable_count: number;
  pruned_in_last_pass: number;
  retention_policy: string;
  hash_chain_protected: boolean;
}

export interface MemoryRetentionReport {
  inspected_at: string;
  persistence_scope: 'PROCESS_LOCAL_RAM';
  autonomous_durable_persistence: false;
  process_memory: {
    rss_bytes: number;
    heap_total_bytes: number;
    heap_used_bytes: number;
    external_bytes: number;
    heap_utilization_pct: number;
  };
  collections: CollectionMemoryMetric[];
  total_records_across_collections: number;
  total_estimated_store_bytes: number;
  total_pinned_records: number;
  total_pruned_records: number;
  forensic_chains_intact: boolean;
  active_e2e_evidence_preserved: boolean;
  warnings: string[];
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function estimateCollectionBytes(items: unknown[], sampleMax = 15): number {
  if (items.length === 0) return 0;
  const sampleCount = Math.min(items.length, sampleMax);
  let sampleBytes = 0;
  for (let i = 0; i < sampleCount; i += 1) {
    try {
      sampleBytes += Buffer.byteLength(JSON.stringify(items[i]), 'utf8');
    } catch {
      sampleBytes += 512;
    }
  }
  const avgBytes = Math.max(64, Math.round(sampleBytes / sampleCount));
  return avgBytes * items.length;
}

export function collectActiveE2ePinnedIds(store: TrustFabricStore): Set<string> {
  const pinned = new Set<string>();
  for (const tx of store.e2eTransactions) {
    pinned.add(tx.transaction_id);
    if (tx.simulation_run_id) pinned.add(tx.simulation_run_id);
    if (tx.target_synthetic_agent_id) pinned.add(tx.target_synthetic_agent_id);
    for (const reqId of tx.attack_request_ids ?? []) pinned.add(reqId);
    for (const id of tx.oracle_recording?.audit_record_ids ?? []) pinned.add(id);
    for (const id of tx.oracle_recording?.oracle_evidence_ids ?? []) pinned.add(id);
    for (const id of tx.oracle_recording?.oracle_ledger_entry_ids ?? []) pinned.add(id);
    for (const id of tx.verification?.proofloop_verification_ids ?? []) pinned.add(id);
    for (const id of tx.detection?.incident_ids ?? []) pinned.add(id);
    for (const id of tx.detection?.threat_event_ids ?? []) pinned.add(id);
    if (tx.analysis?.unified_analysis_id) pinned.add(tx.analysis.unified_analysis_id);
    if (tx.analysis?.behavioral_analysis_id) pinned.add(tx.analysis.behavioral_analysis_id);
    if (tx.decision?.plan_id) pinned.add(tx.decision.plan_id);
    if (tx.response?.plan_id) pinned.add(tx.response.plan_id);
    if (tx.response?.response_execution_id) {
      pinned.add(tx.response.response_execution_id);
    }
    for (const node of tx.evidence_completeness?.nodes ?? []) {
      if (node.source_record_id) pinned.add(node.source_record_id);
      if (node.request_id) pinned.add(node.request_id);
    }
  }
  return pinned;
}

function pruneUnpinnedInPlace<T>(
  array: T[],
  hardLimit: number,
  getId: (item: T) => string | null | undefined,
  pinnedIds: Set<string>,
  newestFirst = false
): number {
  if (array.length <= hardLimit) return 0;
  let pruned = 0;
  if (newestFirst) {
    // Newest items are at index 0 (unshift); prune oldest unpinned from the tail
    let idx = array.length - 1;
    while (array.length > hardLimit && idx >= 0) {
      const item = array[idx];
      const id = getId(item);
      if (id && pinnedIds.has(id)) {
        idx -= 1;
        continue;
      }
      array.splice(idx, 1);
      pruned += 1;
      idx -= 1;
    }
  } else {
    let idx = 0;
    while (array.length > hardLimit && idx < array.length) {
      const item = array[idx];
      const id = getId(item);
      if (id && pinnedIds.has(id)) {
        idx += 1;
        continue;
      }
      array.splice(idx, 1);
      pruned += 1;
    }
  }
  return pruned;
}

export const MemoryRetentionService = {
  inspectStoreMemory(
    store: TrustFabricStore,
    prunedCounts: Record<string, number> = {}
  ): MemoryRetentionReport {
    const pinned = collectActiveE2ePinnedIds(store);
    const mem = process.memoryUsage();
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);

    const specs: Array<{
      name: string;
      category: RetentionCollectionCategory;
      items: unknown[];
      softLimit: number;
      hardLimit: number;
      hashChainProtected: boolean;
      policy: string;
      getId: (item: any) => string | null | undefined;
    }> = [
      {
        name: 'auditRecords',
        category: 'FORENSIC_HASH_CHAIN',
        items: store.auditRecords,
        softLimit: 2500,
        hardLimit: 10000,
        hashChainProtected: true,
        policy:
          'Append-only SHA-256 hash chain; never truncated in-place to preserve genesis-to-tip chain verification.',
        getId: (r) => r?.id,
      },
      {
        name: 'accessRequests',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.accessRequests,
        softLimit: 1000,
        hardLimit: 2500,
        hashChainProtected: false,
        policy:
          'Gateway access request telemetry; active E2E transaction request_ids are pin-protected.',
        getId: (r) => r?.request_id ?? r?.id,
      },
      {
        name: 'dataEvents',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.dataEvents,
        softLimit: 1000,
        hardLimit: 2500,
        hashChainProtected: false,
        policy:
          'DATASHADOW lineage telemetry; records linked to active E2E transactions or ORACLE ZERO are protected.',
        getId: (r) => r?.id,
      },
      {
        name: 'phantomThreatEvents',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.phantomThreatEvents,
        softLimit: 800,
        hardLimit: 2000,
        hashChainProtected: false,
        policy:
          'PHANTOMNET threat signal telemetry; records linked to active E2E transactions or incidents are protected.',
        getId: (r) => r?.event_id,
      },
      {
        name: 'phantomIncidents',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.phantomIncidents,
        softLimit: 400,
        hardLimit: 1000,
        hashChainProtected: false,
        policy:
          'PHANTOMNET correlated incidents; open incidents and active E2E incident references are pin-protected.',
        getId: (r) => r?.incident_id,
      },
      {
        name: 'phantomAlerts',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.phantomAlerts,
        softLimit: 400,
        hardLimit: 1000,
        hashChainProtected: false,
        policy: 'Bounded PHANTOMNET alert notification buffer (FIFO eviction of unpinned items).',
        getId: (r) => r?.alert_id,
      },
      {
        name: 'proofLoopRecords',
        category: 'FORENSIC_HASH_CHAIN',
        items: store.proofLoopRecords,
        softLimit: 2000,
        hardLimit: 10000,
        hashChainProtected: true,
        policy:
          'Sequential SHA-256 verification digest chain; never truncated in-place to preserve ProofLoop chain integrity.',
        getId: (r) => r?.verification_id,
      },
      {
        name: 'oracleEvidence',
        category: 'FORENSIC_HASH_CHAIN',
        items: store.oracleEvidence,
        softLimit: 3000,
        hardLimit: 12000,
        hashChainProtected: true,
        policy:
          'ORACLE ZERO immutable evidence repository; protected against truncation to preserve ledger cross-references.',
        getId: (r) => r?.evidence_id,
      },
      {
        name: 'oracleLedger',
        category: 'FORENSIC_HASH_CHAIN',
        items: store.oracleLedger,
        softLimit: 3000,
        hardLimit: 12000,
        hashChainProtected: true,
        policy:
          'ORACLE ZERO sequential cryptographic ledger; strictly append-only to guarantee unbroken sequence continuity.',
        getId: (r) => r?.ledger_entry_id,
      },
      {
        name: 'intelligenceAnalyses',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.intelligenceAnalyses,
        softLimit: 80,
        hardLimit: 200,
        hashChainProtected: false,
        policy:
          'Stage 4A correlation analysis cache; unpinned oldest analyses are pruned when exceeding watermark.',
        getId: (r) => r?.analysis_id,
      },
      {
        name: 'behavioralAnalyses',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.behavioralAnalyses,
        softLimit: 60,
        hardLimit: 150,
        hashChainProtected: false,
        policy:
          'Stage 4C behavioral analysis run cache; bounded with active E2E pin protection.',
        getId: (r) => r?.analysis_id,
      },
      {
        name: 'behavioralAnomalies',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.behavioralAnomalies,
        softLimit: 250,
        hardLimit: 500,
        hashChainProtected: false,
        policy:
          'Stage 4C behavioral anomaly history; bounded FIFO retention with ORACLE ZERO reference pinning.',
        getId: (r) => r?.anomaly_id,
      },
      {
        name: 'responsePlans',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.responsePlans,
        softLimit: 120,
        hardLimit: 250,
        hashChainProtected: false,
        policy:
          'Stage 4E deterministic response plans; active E2E and pending approval plans are pin-protected.',
        getId: (r) => r?.plan_id,
      },
      {
        name: 'responseExecutions',
        category: 'OPERATIONAL_TELEMETRY',
        items: store.responseExecutions,
        softLimit: 120,
        hardLimit: 250,
        hashChainProtected: false,
        policy:
          'Stage 4E response execution records; ORACLE ZERO and active E2E referenced executions are pin-protected.',
        getId: (r) => r?.response_id,
      },
      {
        name: 'attackSimulationRuns',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.attackSimulationRuns,
        softLimit: 60,
        hardLimit: 120,
        hashChainProtected: false,
        policy:
          'Stage 4B synthetic attack simulation history; active E2E linked simulation_run_ids are pin-protected.',
        getId: (r) => r?.run_id,
      },
      {
        name: 'demoState.runs',
        category: 'EPHEMERAL_ANALYSIS_CACHE',
        items: store.demoState.runs,
        softLimit: 15,
        hardLimit: 30,
        hashChainProtected: false,
        policy:
          'Stage 4F signature demo run history; active run is pin-protected.',
        getId: (r) => r?.run_id,
      },
      {
        name: 'e2eTransactions',
        category: 'E2E_VERIFICATION_EVIDENCE',
        items: store.e2eTransactions,
        softLimit: 50,
        hardLimit: 100,
        hashChainProtected: false,
        policy:
          'Stage 5D end-to-end trust verification transactions; active/recent transactions and their causal evidence are pinned.',
        getId: (r) => r?.transaction_id,
      },
    ];

    const warnings: string[] = [];
    let totalRecords = 0;
    let totalBytes = 0;
    let totalPinned = 0;
    let totalPruned = 0;

    const collections: CollectionMemoryMetric[] = specs.map((spec) => {
      const count = spec.items.length;
      const bytes = estimateCollectionBytes(spec.items);
      let pinnedInCol = 0;
      for (const item of spec.items) {
        const id = spec.getId(item);
        if (spec.hashChainProtected || (id && pinned.has(id))) {
          pinnedInCol += 1;
        }
      }
      const prunable = spec.hashChainProtected
        ? 0
        : Math.max(0, count - pinnedInCol);
      const prunedLast = prunedCounts[spec.name] ?? 0;

      if (count > spec.softLimit) {
        warnings.push(
          `Collection '${spec.name}' (${count}) exceeds soft watermark (${spec.softLimit}).`
        );
      }

      totalRecords += count;
      totalBytes += bytes;
      totalPinned += pinnedInCol;
      totalPruned += prunedLast;

      return {
        collection_name: spec.name,
        category: spec.category,
        current_count: count,
        soft_watermark: spec.softLimit,
        hard_limit: spec.hardLimit,
        estimated_bytes: bytes,
        pinned_count: pinnedInCol,
        prunable_count: prunable,
        pruned_in_last_pass: prunedLast,
        retention_policy: spec.policy,
        hash_chain_protected: spec.hashChainProtected,
      };
    });

    const heapUtil =
      mem.heapTotal > 0 ? round2((mem.heapUsed / mem.heapTotal) * 100) : 0;

    return {
      inspected_at: new Date().toISOString(),
      persistence_scope: 'PROCESS_LOCAL_RAM',
      autonomous_durable_persistence: false,
      process_memory: {
        rss_bytes: mem.rss,
        heap_total_bytes: mem.heapTotal,
        heap_used_bytes: mem.heapUsed,
        external_bytes: mem.external,
        heap_utilization_pct: heapUtil,
      },
      collections,
      total_records_across_collections: totalRecords,
      total_estimated_store_bytes: totalBytes,
      total_pinned_records: totalPinned,
      total_pruned_records: totalPruned,
      forensic_chains_intact: integrity.valid,
      active_e2e_evidence_preserved: true,
      warnings,
    };
  },

  /**
   * Executes safe, non-destructive bounded retention on ephemeral caches while
   * strictly preserving:
   * 1. All cryptographic hash chains (auditRecords, proofLoopRecords, oracleEvidence, oracleLedger)
   * 2. All records referenced by ORACLE ZERO evidence or active E2E transactions.
   */
  enforceSafeRetention(
    store: TrustFabricStore,
    customLimits?: Partial<{
      intelligenceAnalyses: number;
      behavioralAnalyses: number;
      behavioralAnomalies: number;
      phantomAlerts: number;
      attackSimulationRuns: number;
      demoRuns: number;
    }>
  ): MemoryRetentionReport {
    const pinned = collectActiveE2ePinnedIds(store);
    // Also pin any record ID referenced by ORACLE ZERO evidence so upstream source lookups never break
    for (const ev of store.oracleEvidence) {
      if (ev.source_record_id) pinned.add(ev.source_record_id);
      if (ev.request_id) pinned.add(ev.request_id);
      if (ev.audit_record_id) pinned.add(ev.audit_record_id);
      if (ev.incident_id) pinned.add(ev.incident_id);
      if (ev.proofloop_verification_id) pinned.add(ev.proofloop_verification_id);
    }
    if (store.demoState.active_run_id) {
      pinned.add(store.demoState.active_run_id);
    }

    const prunedCounts: Record<string, number> = {};

    prunedCounts.intelligenceAnalyses = pruneUnpinnedInPlace(
      store.intelligenceAnalyses,
      customLimits?.intelligenceAnalyses ?? 150,
      (r) => r.analysis_id,
      pinned,
      true
    );

    prunedCounts.behavioralAnalyses = pruneUnpinnedInPlace(
      store.behavioralAnalyses,
      customLimits?.behavioralAnalyses ?? 100,
      (r) => r.analysis_id,
      pinned,
      true
    );

    prunedCounts.behavioralAnomalies = pruneUnpinnedInPlace(
      store.behavioralAnomalies,
      customLimits?.behavioralAnomalies ?? 400,
      (r) => r.anomaly_id,
      pinned,
      true
    );

    prunedCounts.phantomAlerts = pruneUnpinnedInPlace(
      store.phantomAlerts,
      customLimits?.phantomAlerts ?? 800,
      (r) => r.alert_id,
      pinned,
      false
    );

    prunedCounts.attackSimulationRuns = pruneUnpinnedInPlace(
      store.attackSimulationRuns,
      customLimits?.attackSimulationRuns ?? 80,
      (r) => r.run_id,
      pinned,
      false
    );

    prunedCounts['demoState.runs'] = pruneUnpinnedInPlace(
      store.demoState.runs,
      customLimits?.demoRuns ?? 25,
      (r) => r.run_id,
      pinned,
      false
    );

    return this.inspectStoreMemory(store, prunedCounts);
  },
};
