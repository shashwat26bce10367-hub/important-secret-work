import type { TrustFabricStore } from '../../store.ts';
import type {
  AttackScenarioDefinition,
  AttackScenarioId,
  AttackSimulationResetResult,
  AttackSimulationRunRecord,
} from '../../types.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import {
  AttackExecutionService,
  type ExecuteAttackScenarioOptions,
} from './attackExecutionService.ts';
import { AttackResultService } from './attackResultService.ts';
import { AttackScenarioRegistry } from './attackScenarioRegistry.ts';

export const AttackSimulationEngine = {
  getHealth(store: TrustFabricStore) {
    const scenarios = AttackScenarioRegistry.listScenarios();
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const activeSyntheticAgents = store.agents.filter(
      (a) => a.id.startsWith('SIM-AGT-') && a.status !== 'DEACTIVATED'
    ).length;

    return {
      module: 'ADVANCED_ATTACK_SIMULATION_ENGINE',
      stage: '4B',
      tagline: 'INTELLIGENCE WITHOUT BLIND TRUST',
      status: integrity.valid ? 'OPERATIONAL' : 'INTEGRITY_ALERT',
      total_scenarios: scenarios.length,
      scenario_ids: scenarios.map((s) => s.scenario_id),
      total_runs: store.attackSimulationRuns.length,
      active_runs: store.attackSimulationRuns.filter(
        (r) => r.status === 'COMPLETED'
      ).length,
      reset_runs: store.attackSimulationRuns.filter((r) => r.status === 'RESET')
        .length,
      active_synthetic_actors: activeSyntheticAgents,
      connected_security_modules: [
        'SECURITY_GATEWAY',
        'DELEGATE_ZERO',
        'DATASHADOW',
        'PHANTOMNET',
        'PROOFLOOP',
        'ORACLE_ZERO',
        'UNIFIED_INTELLIGENCE',
      ],
      execution_safety: {
        synthetic_isolation_enforced: true,
        real_agent_mutation_blocked: true,
        permanent_evidence_preserved_on_reset: true,
        external_commands_disabled: true,
      },
      cross_module_integrity_status: integrity.overall_status,
      autonomous_durable_persistence: false as const,
      persistence_scope: 'PROCESS_LOCAL_RAM' as const,
      timestamp: new Date().toISOString(),
    };
  },

  listScenarios(): AttackScenarioDefinition[] {
    return AttackScenarioRegistry.listScenarios();
  },

  getScenario(scenarioId: string): AttackScenarioDefinition | null {
    return AttackScenarioRegistry.getScenario(scenarioId);
  },

  async executeScenario(
    store: TrustFabricStore,
    options: ExecuteAttackScenarioOptions
  ): Promise<AttackSimulationRunRecord> {
    const rawRun = await AttackExecutionService.executeScenario(store, options);
    return AttackResultService.recordRun(store, rawRun);
  },

  listRuns(
    store: TrustFabricStore,
    options?: { scenario_id?: AttackScenarioId | string | null; limit?: number }
  ): AttackSimulationRunRecord[] {
    return AttackResultService.listRuns(store, options);
  },

  getRun(
    store: TrustFabricStore,
    runId: string
  ): AttackSimulationRunRecord | null {
    return AttackResultService.getRunById(store, runId);
  },

  resetRun(
    store: TrustFabricStore,
    runId: string,
    actor: string,
    reason?: string
  ): AttackSimulationResetResult {
    return AttackResultService.resetRun(store, runId, actor, reason);
  },
};
