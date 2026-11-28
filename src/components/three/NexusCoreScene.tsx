import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import {
  AutonomousAgent,
  EnterpriseResource,
  ModuleId,
  NexusLayerState,
  SimulationScenario,
} from '../../types/nexus';
import type {
  AgentRuntimeStatusOut,
  BehavioralDetectionStatus,
  DemoRunRecordOut,
  ResponseExecutionOut,
} from '../../types/api';
import {
  deriveAgentVisualState,
  type UniverseConnectionModel,
  type UniverseThreatBeaconModel,
} from '../../services/commandCenterData';

interface NexusCoreSceneProps {
  agents: AutonomousAgent[];
  resources: EnterpriseResource[];
  activeModule: ModuleId;
  selectedAgentId: string | null;
  selectedResourceId: string | null;
  layers: NexusLayerState;
  cameraPreset: 'orbital' | 'top' | 'core' | 'horizon';
  zenMode: boolean;
  behavioralStatuses?: Record<string, BehavioralDetectionStatus>;
  latestResponseExecution?: ResponseExecutionOut | null;
  universeConnections?: UniverseConnectionModel[];
  threatBeacons?: UniverseThreatBeaconModel[];
  selectedConnectionId?: string | null;
  selectedThreatBeaconId?: string | null;
  activeSimulation: {
    scenario: SimulationScenario;
    stepIndex: number;
    running: boolean;
  } | null;
  activeDemoState?: DemoRunRecordOut | null;
  runtimeAgents?: AgentRuntimeStatusOut[];
  onSelectAgent: (id: string | null) => void;
  onSelectResource: (id: string | null) => void;
  onSelectConnection?: (conn: UniverseConnectionModel | null) => void;
  onSelectThreatIndicator?: (beacon: UniverseThreatBeaconModel | null) => void;
  onReturnToUniverse?: () => void;
}

const _vec3 = new THREE.Vector3();
const _targetCam = new THREE.Vector3();
const _targetLook = new THREE.Vector3();
const _curvePoint = new THREE.Vector3();
const _tmpVecA = new THREE.Vector3();
const _fallbackStart = new THREE.Vector3(-5.8, 1.8, 3.6);
const _fallbackEnd = new THREE.Vector3(4.6, -1.6, -2.4);
const _camOffsetAgent = new THREE.Vector3(0, 2.2, 0);
const _camOffsetResource = new THREE.Vector3(0, 2.0, 0);

/**
 * Pure helper to detect WebGL availability without leaking a context.
 * Exported for deterministic unit testing of WebGL fallback handling.
 */
export function detectWebGLSupport(
  canvasFactory?: () => { getContext: (id: string) => unknown } | null
): { supported: boolean; isSoftwareGl: boolean } {
  try {
    const canvas = canvasFactory
      ? canvasFactory()
      : typeof document !== 'undefined'
      ? document.createElement('canvas')
      : null;
    if (!canvas) return { supported: false, isSoftwareGl: true };
    const gl = (canvas.getContext('webgl2') ||
      canvas.getContext('webgl')) as WebGLRenderingContext | null;
    if (!gl) return { supported: false, isSoftwareGl: true };
    const ext = gl.getExtension ? gl.getExtension('WEBGL_debug_renderer_info') : null;
    const param = ext ? (ext as { UNMASKED_RENDERER_WEBGL?: number }).UNMASKED_RENDERER_WEBGL || gl.RENDERER : gl.RENDERER;
    const gpu = String((gl.getParameter ? gl.getParameter(param) : '') || '');
    const loseExt = gl.getExtension ? gl.getExtension('WEBGL_lose_context') : null;
    if (loseExt && typeof (loseExt as { loseContext?: () => void }).loseContext === 'function') {
      (loseExt as { loseContext: () => void }).loseContext();
    }
    const isSoftwareGl = /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
    return { supported: true, isSoftwareGl };
  } catch {
    return { supported: false, isSoftwareGl: true };
  }
}

export type GraphicsQualityLevel = 'ULTRA' | 'HIGH' | 'BALANCED' | 'PERFORMANCE' | 'LOW-END';

export interface GraphicsQualitySettings {
  level: GraphicsQualityLevel;
  maxPixelRatio: number;
  particleCount: number;
  enableAntialias: boolean;
  shadowsEnabled: boolean;
  pacingMs: number;
}

export const QUALITY_CONFIGS: Record<GraphicsQualityLevel, GraphicsQualitySettings> = {
  ULTRA: {
    level: 'ULTRA',
    maxPixelRatio: 2.0,
    particleCount: 1600,
    enableAntialias: true,
    shadowsEnabled: false,
    pacingMs: 0,
  },
  HIGH: {
    level: 'HIGH',
    maxPixelRatio: 1.75,
    particleCount: 1100,
    enableAntialias: true,
    shadowsEnabled: false,
    pacingMs: 0,
  },
  BALANCED: {
    level: 'BALANCED',
    maxPixelRatio: 1.25,
    particleCount: 650,
    enableAntialias: true,
    shadowsEnabled: false,
    pacingMs: 0,
  },
  PERFORMANCE: {
    level: 'PERFORMANCE',
    maxPixelRatio: 1.0,
    particleCount: 300,
    enableAntialias: false,
    shadowsEnabled: false,
    pacingMs: 0,
  },
  'LOW-END': {
    level: 'LOW-END',
    maxPixelRatio: 0.85,
    particleCount: 90,
    enableAntialias: false,
    shadowsEnabled: false,
    pacingMs: 40,
  },
};

export function resolveInitialQualityLevel(isSoftwareGl: boolean): GraphicsQualityLevel {
  if (isSoftwareGl) return 'PERFORMANCE';
  if (typeof window !== 'undefined' && window.devicePixelRatio && window.devicePixelRatio < 1.25) {
    return 'BALANCED';
  }
  return 'HIGH';
}

function getAgentColor(status: AutonomousAgent['status']): number {
  switch (status) {
    case 'trusted':
      return 0x22d3ee; // Electric Cyan
    case 'elevated':
      return 0x818cf8; // Plasma Indigo
    case 'suspicious':
      return 0xf59e0b; // Amber Warning
    case 'quarantined':
      return 0xef4444; // Crimson Quarantine
  }
}

function getResourceColor(res: EnterpriseResource): number {
  if (res.isDecoy) return 0xf43f5e; // Phantom Crimson
  if (res.classification === 'confidential') return 0xa855f7; // Ultraviolet
  if (res.classification === 'internal') return 0x3b82f6; // Plasma Blue
  return 0x10b981; // Emerald
}

function getBehavioralStatusColor(status: BehavioralDetectionStatus | undefined): number {
  switch (status) {
    case 'CONFIRMED_VIOLATION':
      return 0xef4444; // Crimson
    case 'HIGH_RISK':
      return 0xf97316; // Orange
    case 'SUSPICIOUS':
      return 0xf59e0b; // Amber
    case 'SYNTHETIC_DEMO_ACTIVITY':
      return 0xa855f7; // Ultraviolet
    case 'NORMAL':
      return 0x22d3ee; // Electric Cyan
    case 'COLD_START':
    case 'INSUFFICIENT_DATA':
    default:
      return 0x64748b; // Slate
  }
}

export const NexusCoreScene: React.FC<NexusCoreSceneProps> = ({
  agents,
  resources,
  activeModule,
  selectedAgentId,
  selectedResourceId,
  layers,
  cameraPreset,
  zenMode,
  behavioralStatuses,
  latestResponseExecution = null,
  universeConnections = [],
  threatBeacons = [],
  selectedConnectionId = null,
  selectedThreatBeaconId = null,
  activeSimulation,
  activeDemoState = null,
  runtimeAgents = [],
  onSelectAgent,
  onSelectResource,
  onSelectConnection,
  onSelectThreatIndicator,
  onReturnToUniverse,
}) => {
  const mountRef = useRef<HTMLDivElement>(null);
  const labelRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const [contextLost, setContextLost] = useState(false);
  const [webglUnavailable, setWebglUnavailable] = useState(false);
  const [hoveredEntity, setHoveredEntity] = useState<{
    kind: 'agent' | 'resource' | 'core' | 'connection' | 'threat';
    name: string;
    subtitle: string;
  } | null>(null);

  // Store latest reactive props in refs so WebGL loop never restarts
  const propsRef = useRef({
    agents,
    resources,
    activeModule,
    selectedAgentId,
    selectedResourceId,
    layers,
    cameraPreset,
    zenMode,
    behavioralStatuses,
    latestResponseExecution,
    universeConnections,
    threatBeacons,
    selectedConnectionId,
    selectedThreatBeaconId,
    activeSimulation,
    activeDemoState,
    runtimeAgents,
    onSelectAgent,
    onSelectResource,
    onSelectConnection,
    onSelectThreatIndicator,
    onReturnToUniverse,
  });
  propsRef.current = {
    agents,
    resources,
    activeModule,
    selectedAgentId,
    selectedResourceId,
    layers,
    cameraPreset,
    zenMode,
    behavioralStatuses,
    latestResponseExecution,
    universeConnections,
    threatBeacons,
    selectedConnectionId,
    selectedThreatBeaconId,
    activeSimulation,
    activeDemoState,
    runtimeAgents,
    onSelectAgent,
    onSelectResource,
    onSelectConnection,
    onSelectThreatIndicator,
    onReturnToUniverse,
  };

  // Track camera transition trigger when module/preset/selection changes
  const cameraTransitionActiveRef = useRef(true);
  const lastFocusKeyRef = useRef('');
  const syncEntitiesRef = useRef<(() => void) | null>(null);
  const focusKey = `${activeModule}:${cameraPreset}:${selectedAgentId ?? ''}:${selectedResourceId ?? ''}:${activeSimulation?.scenario.id ?? ''}:${activeDemoState?.run_id ?? ''}`;
  if (focusKey !== lastFocusKeyRef.current) {
    lastFocusKeyRef.current = focusKey;
    cameraTransitionActiveRef.current = true;
  }

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const webglProbe = detectWebGLSupport();
    if (!webglProbe.supported) {
      setWebglUnavailable(true);
      return;
    }
    const isSoftwareGl = webglProbe.isSoftwareGl;
    let currentQualityLevel: GraphicsQualityLevel = resolveInitialQualityLevel(isSoftwareGl);
    let qualityConfig = QUALITY_CONFIGS[currentQualityLevel];
    const width = container.clientWidth || window.innerWidth;
    const height = container.clientHeight || window.innerHeight;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x05070b);
    scene.fog = new THREE.FogExp2(0x05070b, 0.026);

    const camera = new THREE.PerspectiveCamera(48, width / height, 0.1, 140);
    camera.position.set(0, 5.2, 14.5);

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl && qualityConfig.enableAntialias,
        powerPreference: 'high-performance',
        alpha: false,
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, qualityConfig.maxPixelRatio)
    );
    renderer.setSize(width, height);
    renderer.shadowMap.enabled = false;
    container.appendChild(renderer.domElement);

    const onContextLost = (e: Event) => {
      e.preventDefault();
      setContextLost(true);
    };
    const onContextRestored = () => {
      setContextLost(false);
    };
    renderer.domElement.addEventListener('webglcontextlost', onContextLost);
    renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

    // Studio environment map for titanium & crystal reflections
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envTarget = pmremGenerator.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    roomEnv.dispose();
    pmremGenerator.dispose();

    // Controls
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.055;
    controls.minDistance = 4.5;
    controls.maxDistance = 26;
    controls.maxPolarAngle = Math.PI * 0.78;
    controls.minPolarAngle = Math.PI * 0.14;
    controls.enablePan = false;
    controls.addEventListener('start', () => {
      cameraTransitionActiveRef.current = false;
    });

    // 3-Point Spatial Lighting Rig (warm key + cool sky/ground + cyan core rim)
    const hemiLight = new THREE.HemisphereLight(0x7dd3fc, 0x090d16, 0.9);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.8);
    keyLight.position.set(9, 14, 10);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x6366f1, 1.4);
    rimLight.position.set(-10, -4, -10);
    scene.add(rimLight);

    const coreLight = new THREE.PointLight(0x22d3ee, 4.2, 22, 1.5);
    coreLight.position.set(0, 0, 0);
    scene.add(coreLight);

    // =====================================================
    // 1. ARCHITECTURAL BASE GRID & VOLUMETRIC STAR HALO
    // =====================================================
    const floorGroup = new THREE.Group();
    floorGroup.position.y = -4.8;
    scene.add(floorGroup);

    const polarGrid = new THREE.PolarGridHelper(18, 18, 9, 96, 0x1e293b, 0x0f172a);
    (polarGrid.material as THREE.Material).transparent = true;
    (polarGrid.material as THREE.Material).opacity = 0.45;
    floorGroup.add(polarGrid);

    // Volumetric particle dust & ambient intelligence nodes
    const maxParticles = 1600;
    const pPositions = new Float32Array(maxParticles * 3);
    const pColors = new Float32Array(maxParticles * 3);
    const cCyan = new THREE.Color(0x22d3ee);
    const cBlue = new THREE.Color(0x3b82f6);
    const cViolet = new THREE.Color(0xa855f7);
    const cTmp = new THREE.Color();

    for (let i = 0; i < maxParticles; i++) {
      const radius = 5.5 + Math.random() * 19;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      pPositions[i * 3] = radius * Math.sin(phi) * Math.cos(theta);
      pPositions[i * 3 + 1] = (Math.random() - 0.5) * 14;
      pPositions[i * 3 + 2] = radius * Math.sin(phi) * Math.sin(theta);

      const pick = Math.random();
      cTmp.copy(pick < 0.5 ? cCyan : pick < 0.85 ? cBlue : cViolet);
      pColors[i * 3] = cTmp.r;
      pColors[i * 3 + 1] = cTmp.g;
      pColors[i * 3 + 2] = cTmp.b;
    }

    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(pPositions, 3));
    starGeo.setAttribute('color', new THREE.BufferAttribute(pColors, 3));
    starGeo.setDrawRange(0, qualityConfig.particleCount);
    starGeo.computeBoundingSphere();
    const starMat = new THREE.PointsMaterial({
      size: 0.065,
      vertexColors: true,
      transparent: true,
      opacity: 0.65,
      sizeAttenuation: true,
      depthWrite: false,
    });
    const starField = new THREE.Points(starGeo, starMat);
    scene.add(starField);

    // =====================================================
    // 2. MONUMENTAL TRUSTFABRIC CORE (Composite 8-Part Group)
    // =====================================================
    const coreGroup = new THREE.Group();
    scene.add(coreGroup);

    // Part 1: Inner incandescent plasma nucleus
    const nucleusGeo = new THREE.IcosahedronGeometry(0.88, 2);
    const nucleusMat = new THREE.MeshStandardMaterial({
      color: 0x06b6d4,
      emissive: 0x0ea5e9,
      emissiveIntensity: 1.8,
      roughness: 0.15,
      metalness: 0.2,
    });
    const nucleusMesh = new THREE.Mesh(nucleusGeo, nucleusMat);
    coreGroup.add(nucleusMesh);

    // Part 2: Obsidian armored polyhedral cage
    const armorGeo = new THREE.IcosahedronGeometry(1.32, 0);
    const armorMat = new THREE.MeshPhysicalMaterial({
      color: 0x0f172a,
      roughness: 0.22,
      metalness: 0.92,
      clearcoat: 0.9,
      clearcoatRoughness: 0.15,
      wireframe: false,
      transparent: true,
      opacity: 0.86,
      flatShading: true,
    });
    const armorMesh = new THREE.Mesh(armorGeo, armorMat);
    coreGroup.add(armorMesh);

    // Part 3: Core glowing edge lattice
    const armorEdges = new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(1.36, 1));
    const armorEdgeLines = new THREE.LineSegments(
      armorEdges,
      new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.68 })
    );
    coreGroup.add(armorEdgeLines);

    // Part 4-6: Three counter-rotating titanium gyroscopic trust boundary rings
    const ringTitaniumMat = new THREE.MeshStandardMaterial({
      color: 0x334155,
      metalness: 0.92,
      roughness: 0.2,
      emissive: 0x082f49,
      emissiveIntensity: 0.35,
    });

    const gyroRing1 = new THREE.Mesh(new THREE.TorusGeometry(1.85, 0.038, 16, 96), ringTitaniumMat);
    gyroRing1.rotation.x = Math.PI * 0.28;
    coreGroup.add(gyroRing1);

    const gyroRing2 = new THREE.Mesh(
      new THREE.TorusGeometry(2.22, 0.028, 16, 96),
      new THREE.MeshStandardMaterial({
        color: 0x38bdf8,
        emissive: 0x0284c7,
        emissiveIntensity: 0.9,
        metalness: 0.7,
        roughness: 0.2,
      })
    );
    gyroRing2.rotation.y = Math.PI * 0.35;
    gyroRing2.rotation.x = -Math.PI * 0.18;
    coreGroup.add(gyroRing2);

    const gyroRing3 = new THREE.Mesh(new THREE.TorusGeometry(2.65, 0.022, 12, 110), ringTitaniumMat);
    gyroRing3.rotation.x = Math.PI * 0.5;
    coreGroup.add(gyroRing3);

    // Part 6b: Stage 4E executed response orchestration ring (hidden unless a real execution exists)
    const responseCoreRingMat = new THREE.MeshStandardMaterial({
      color: 0x10b981,
      emissive: 0x10b981,
      emissiveIntensity: 0.9,
      transparent: true,
      opacity: 0.72,
      roughness: 0.2,
      metalness: 0.5,
    });
    const responseCoreRing = new THREE.Mesh(
      new THREE.TorusGeometry(2.95, 0.02, 10, 120),
      responseCoreRingMat
    );
    responseCoreRing.rotation.x = Math.PI * 0.38;
    responseCoreRing.rotation.y = Math.PI * 0.22;
    responseCoreRing.visible = false;
    coreGroup.add(responseCoreRing);

    // Part 7: Outer Trust Boundary Sphere (wireframe geodesic shield)
    const boundaryGroup = new THREE.Group();
    const trustShieldGeo = new THREE.IcosahedronGeometry(4.1, 2);
    const trustShieldEdges = new THREE.EdgesGeometry(trustShieldGeo);
    const trustShieldMesh = new THREE.LineSegments(
      trustShieldEdges,
      new THREE.LineBasicMaterial({ color: 0x1e40af, transparent: true, opacity: 0.2 })
    );
    boundaryGroup.add(trustShieldMesh);

    const equatorialRing = new THREE.Mesh(
      new THREE.RingGeometry(4.06, 4.12, 128),
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.32,
      })
    );
    equatorialRing.rotation.x = Math.PI / 2;
    boundaryGroup.add(equatorialRing);
    scene.add(boundaryGroup);

    // Core click proxy
    const coreProxy = new THREE.Mesh(
      new THREE.SphereGeometry(1.75, 16, 16),
      new THREE.MeshBasicMaterial({ visible: false })
    );
    coreProxy.layers.set(1);
    coreProxy.userData = { kind: 'core', name: 'TRUSTFABRIC CORE', subtitle: 'Autonomous Security Kernel' };
    coreGroup.add(coreProxy);

    // =====================================================
    // 3. DYNAMIC AUTONOMOUS AGENTS, RESOURCES & PATHWAYS
    // =====================================================
    const entitiesGroup = new THREE.Group();
    scene.add(entitiesGroup);

    const pathwaysGroup = new THREE.Group();
    scene.add(pathwaysGroup);

    const threatBeaconsGroup = new THREE.Group();
    scene.add(threatBeaconsGroup);

    const clickableMeshes: THREE.Object3D[] = [coreProxy];
    const dynamicClickableMeshes: THREE.Object3D[] = [];
    const agentVisualMap = new Map<
      string,
      {
        group: THREE.Group;
        coreMat: THREE.MeshStandardMaterial;
        ringMesh: THREE.Mesh;
        ringMat: THREE.MeshStandardMaterial;
        behavioralRingMesh: THREE.Mesh;
        behavioralRingMat: THREE.MeshStandardMaterial;
        containmentCageMesh: THREE.LineSegments;
        containmentCageMat: THREE.LineBasicMaterial;
        haloMesh: THREE.Mesh;
        proxy: THREE.Mesh;
        basePos: THREE.Vector3;
        phase: number;
      }
    >();

    const resourceVisualMap = new Map<
      string,
      {
        group: THREE.Group;
        accentMat: THREE.MeshStandardMaterial;
        haloMesh: THREE.Mesh;
        proxy: THREE.Mesh;
        basePos: THREE.Vector3;
        isDecoy: boolean;
      }
    >();

    interface PathwayEntry {
      connectionId: string;
      agentId: string;
      targetId: string;
      curve: THREE.CatmullRomCurve3;
      tubeGeo: THREE.TubeGeometry;
      lineMat: THREE.MeshBasicMaterial;
      pulseMesh: THREE.Mesh;
      pulseMat: THREE.MeshBasicMaterial;
      proxy: THREE.Mesh;
      proxyGeo: THREE.SphereGeometry;
      proxyMat: THREE.MeshBasicMaterial;
      speed: number;
      offset: number;
      isThreat: boolean;
    }

    interface ThreatBeaconEntry {
      beaconId: string;
      agentId: string;
      mesh: THREE.Mesh;
      mat: THREE.MeshStandardMaterial;
      proxy: THREE.Mesh;
      proxyMat: THREE.MeshBasicMaterial;
    }

    const pathways: PathwayEntry[] = [];
    const threatBeaconEntries: ThreatBeaconEntry[] = [];
    const pulseGeo = new THREE.SphereGeometry(0.075, 10, 10);
    pulseGeo.computeBoundingSphere();
    const beaconGeo = new THREE.OctahedronGeometry(0.22, 0);
    beaconGeo.computeBoundingSphere();
    const beaconProxyGeo = new THREE.SphereGeometry(0.42, 10, 10);
    beaconProxyGeo.computeBoundingSphere();

    const disposeObjectGroup = (group: THREE.Object3D) => {
      group.traverse((obj) => {
        const mesh = obj as THREE.Mesh;
        if (mesh.geometry && mesh.geometry !== pulseGeo && mesh.geometry !== beaconGeo && mesh.geometry !== beaconProxyGeo) {
          mesh.geometry.dispose();
        }
        if (mesh.material) {
          if (Array.isArray(mesh.material)) {
            mesh.material.forEach((m) => m.dispose());
          } else {
            mesh.material.dispose();
          }
        }
      });
    };

    const syncEntities = () => {
      const currentAgents = propsRef.current.agents;
      const currentResources = propsRef.current.resources;
      const currentConnections = propsRef.current.universeConnections;
      const currentBeacons = propsRef.current.threatBeacons;
      const currentBehStatuses = propsRef.current.behavioralStatuses;
      const activeAgentIds = new Set(currentAgents.map((a) => a.id));
      const activeResourceIds = new Set(currentResources.map((r) => r.id));

      // Remove stale agents and dispose geometries/materials cleanly
      for (const [id, vis] of agentVisualMap.entries()) {
        if (!activeAgentIds.has(id)) {
          disposeObjectGroup(vis.group);
          entitiesGroup.remove(vis.group);
          const idx = clickableMeshes.indexOf(vis.proxy);
          if (idx >= 0) clickableMeshes.splice(idx, 1);
          agentVisualMap.delete(id);
        }
      }

      // Remove stale resources and dispose geometries/materials cleanly
      for (const [id, vis] of resourceVisualMap.entries()) {
        if (!activeResourceIds.has(id)) {
          disposeObjectGroup(vis.group);
          entitiesGroup.remove(vis.group);
          const idx = clickableMeshes.indexOf(vis.proxy);
          if (idx >= 0) clickableMeshes.splice(idx, 1);
          resourceVisualMap.delete(id);
        }
      }

      // Add or update Agents
      currentAgents.forEach((agent, idx) => {
        const visualState = deriveAgentVisualState({
          agent,
          behavioralStatus: currentBehStatuses?.[agent.id],
          isSyntheticActor: agent.id.startsWith('SIM-AGT-'),
        });
        const hoverSubtitle = `${agent.role} · Trust ${agent.trustScore}% · ${visualState.label}`;
        const existing = agentVisualMap.get(agent.id);
        if (existing) {
          existing.basePos.set(...agent.position);
          existing.proxy.userData.name = `${agent.name} (${agent.id})`;
          existing.proxy.userData.subtitle = hoverSubtitle;
          return;
        }

        const group = new THREE.Group();
        const basePos = new THREE.Vector3(...agent.position);
        group.position.copy(basePos);

        const accentHex = getAgentColor(agent.status);

        const bodyGeo = new THREE.OctahedronGeometry(0.42, 0);
        const bodyMat = new THREE.MeshStandardMaterial({
          color: 0x1e293b,
          metalness: 0.88,
          roughness: 0.24,
          flatShading: true,
        });
        group.add(new THREE.Mesh(bodyGeo, bodyMat));

        const coreMat = new THREE.MeshStandardMaterial({
          color: accentHex,
          emissive: accentHex,
          emissiveIntensity: 1.4,
          roughness: 0.2,
          metalness: 0.1,
        });
        group.add(new THREE.Mesh(new THREE.IcosahedronGeometry(0.22, 1), coreMat));

        const ringMat = new THREE.MeshStandardMaterial({
          color: accentHex,
          emissive: accentHex,
          emissiveIntensity: 0.75,
          metalness: 0.6,
          roughness: 0.25,
        });
        const ringMesh = new THREE.Mesh(new THREE.TorusGeometry(0.62, 0.025, 10, 48), ringMat);
        ringMesh.rotation.x = Math.PI * 0.42;
        group.add(ringMesh);

        const behavioralRingMat = new THREE.MeshStandardMaterial({
          color: 0x64748b,
          emissive: 0x64748b,
          emissiveIntensity: 0.45,
          metalness: 0.35,
          roughness: 0.3,
          transparent: true,
          opacity: 0.55,
        });
        const behavioralRingMesh = new THREE.Mesh(
          new THREE.TorusGeometry(0.78, 0.016, 8, 48),
          behavioralRingMat
        );
        behavioralRingMesh.rotation.x = Math.PI / 2;
        behavioralRingMesh.visible = false;
        group.add(behavioralRingMesh);

        // Stage 4E executed containment wireframe cage (strictly driven by real suspended/contained state)
        const containmentCageMat = new THREE.LineBasicMaterial({
          color: 0xef4444,
          transparent: true,
          opacity: 0.78,
        });
        const containmentCageMesh = new THREE.LineSegments(
          new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.92, 0)),
          containmentCageMat
        );
        containmentCageMesh.visible = agent.status === 'quarantined';
        group.add(containmentCageMesh);

        const haloMesh = new THREE.Mesh(
          new THREE.RingGeometry(0.75, 0.84, 48),
          new THREE.MeshBasicMaterial({
            color: 0xffffff,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0,
          })
        );
        haloMesh.rotation.x = Math.PI / 2;
        group.add(haloMesh);

        const proxy = new THREE.Mesh(
          new THREE.SphereGeometry(0.85, 12, 12),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        proxy.layers.set(1);
        proxy.userData = {
          kind: 'agent',
          id: agent.id,
          name: agent.name,
          subtitle: agent.role,
        };
        group.add(proxy);
        clickableMeshes.push(proxy);

        entitiesGroup.add(group);
        agentVisualMap.set(agent.id, {
          group,
          coreMat,
          ringMesh,
          ringMat,
          behavioralRingMesh,
          behavioralRingMat,
          containmentCageMesh,
          containmentCageMat,
          haloMesh,
          proxy,
          basePos,
          phase: idx * 1.15,
        });
      });

      // Add or update Resources
      currentResources.forEach((res) => {
        const existing = resourceVisualMap.get(res.id);
        const accentHex = getResourceColor(res);
        if (existing) {
          existing.basePos.set(...res.position);
          existing.accentMat.color.setHex(accentHex);
          existing.accentMat.emissive.setHex(accentHex);
          existing.proxy.userData.name = res.name;
          existing.proxy.userData.subtitle = res.isDecoy
            ? 'PhantomNet Deception Asset'
            : `${res.classification.toUpperCase()} · ${res.recordsCount}`;
          return;
        }

        const group = new THREE.Group();
        const basePos = new THREE.Vector3(...res.position);
        group.position.copy(basePos);

        const accentMat = new THREE.MeshStandardMaterial({
          color: accentHex,
          emissive: accentHex,
          emissiveIntensity: res.isDecoy ? 1.5 : 0.85,
          metalness: 0.5,
          roughness: 0.25,
        });

        const platterMat = new THREE.MeshStandardMaterial({
          color: 0x0f172a,
          metalness: 0.88,
          roughness: 0.26,
        });

        if (res.isDecoy) {
          const crystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.55, 0), accentMat);
          crystal.scale.set(0.85, 1.35, 0.85);
          group.add(crystal);

          const cage = new THREE.LineSegments(
            new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.74, 0)),
            new THREE.LineBasicMaterial({ color: 0xf43f5e, transparent: true, opacity: 0.7 })
          );
          group.add(cage);
        } else {
          for (let tier = -1; tier <= 1; tier++) {
            const disc = new THREE.Mesh(new THREE.CylinderGeometry(0.48, 0.48, 0.14, 6), platterMat);
            disc.position.y = tier * 0.24;
            group.add(disc);

            const trim = new THREE.Mesh(new THREE.TorusGeometry(0.49, 0.015, 8, 6), accentMat);
            trim.rotation.x = Math.PI / 2;
            trim.rotation.z = Math.PI / 6;
            trim.position.y = tier * 0.24;
            group.add(trim);
          }

          const spire = new THREE.Mesh(new THREE.CylinderGeometry(0.14, 0.14, 0.82, 8), accentMat);
          group.add(spire);
        }

        const haloMesh = new THREE.Mesh(
          new THREE.RingGeometry(0.7, 0.78, 36),
          new THREE.MeshBasicMaterial({
            color: 0xffffff,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0,
          })
        );
        haloMesh.rotation.x = Math.PI / 2;
        group.add(haloMesh);

        const proxy = new THREE.Mesh(
          new THREE.SphereGeometry(0.82, 12, 12),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        proxy.layers.set(1);
        proxy.userData = {
          kind: 'resource',
          id: res.id,
          name: res.name,
          subtitle: res.isDecoy
            ? 'PhantomNet Deception Asset'
            : `${res.classification.toUpperCase()} · ${res.recordsCount}`,
        };
        group.add(proxy);
        clickableMeshes.push(proxy);

        entitiesGroup.add(group);
        resourceVisualMap.set(res.id, {
          group,
          accentMat,
          haloMesh,
          proxy,
          basePos,
          isDecoy: res.isDecoy,
        });
      });

      // Rebuild pathways & threat beacons cleanly with full resource disposal
      while (pathwaysGroup.children.length > 0) {
        pathwaysGroup.remove(pathwaysGroup.children[0]);
      }
      while (threatBeaconsGroup.children.length > 0) {
        threatBeaconsGroup.remove(threatBeaconsGroup.children[0]);
      }
      for (const mesh of dynamicClickableMeshes) {
        const idx = clickableMeshes.indexOf(mesh);
        if (idx >= 0) clickableMeshes.splice(idx, 1);
      }
      dynamicClickableMeshes.length = 0;

      pathways.forEach((p) => {
        p.tubeGeo.dispose();
        p.lineMat.dispose();
        p.pulseMat.dispose();
        p.proxyGeo.dispose();
        p.proxyMat.dispose();
      });
      pathways.length = 0;

      threatBeaconEntries.forEach((b) => {
        b.mat.dispose();
        b.proxyMat.dispose();
      });
      threatBeaconEntries.length = 0;

      const resolveNodePos = (kind: 'agent' | 'resource', id: string): THREE.Vector3 | null => {
        if (kind === 'agent') {
          const ag = currentAgents.find((a) => a.id === id);
          return ag ? new THREE.Vector3(...ag.position) : null;
        }
        const res = currentResources.find((r) => r.id === id);
        return res ? new THREE.Vector3(...res.position) : null;
      };

      const edgeList: UniverseConnectionModel[] =
        currentConnections.length > 0
          ? currentConnections
          : currentAgents.flatMap((agent) =>
              agent.connectedResources
                .map((resId): UniverseConnectionModel | null => {
                  const res = currentResources.find((r) => r.id === resId);
                  if (!res) return null;
                  const suspicious =
                    agent.status === 'quarantined' || agent.status === 'suspicious' || res.isDecoy;
                  return {
                    id: `data:${agent.id}->${res.id}`,
                    kind: res.isDecoy ? 'THREAT_VECTOR' : 'DATA_ACCESS',
                    sourceKind: 'agent',
                    sourceId: agent.id,
                    sourceLabel: agent.name,
                    targetKind: 'resource',
                    targetId: res.id,
                    targetLabel: res.name,
                    label: res.isDecoy ? 'Decoy Trap Vector' : 'Data-Access Path',
                    severity: res.isDecoy ? 'CRITICAL' : 'INFO',
                    suspicious,
                    isSyntheticDemo: agent.id.startsWith('SIM-AGT-'),
                    provenance: agent.id.startsWith('SIM-AGT-')
                      ? 'SYNTHETIC_DEMO_EVIDENCE'
                      : 'LIVE_BACKEND_EVIDENCE',
                    timestamp: null,
                    recordIds: [],
                    detail: `${agent.name} → ${res.name}`,
                  };
                })
                .filter((x): x is UniverseConnectionModel => x !== null)
            );

      edgeList.forEach((conn, idx) => {
        const aPos = resolveNodePos(conn.sourceKind, conn.sourceId);
        const bPos = resolveNodePos(conn.targetKind, conn.targetId);
        if (!aPos || !bPos) return;

        const isAgentToAgent = conn.sourceKind === 'agent' && conn.targetKind === 'agent';
        const mid = aPos.clone().add(bPos).multiplyScalar(isAgentToAgent ? 0.5 : 0.34);
        mid.y += (isAgentToAgent ? 1.15 : 0.45) * (idx % 2 === 0 ? 1 : -1);
        const curve = new THREE.CatmullRomCurve3([aPos, mid, bPos]);

        const isThreat = conn.suspicious || conn.kind === 'THREAT_VECTOR' || conn.kind === 'SECURITY_EVENT';
        const colorHex = isThreat
          ? 0xef4444
          : conn.kind === 'DELEGATION'
          ? 0xa855f7
          : isAgentToAgent
          ? 0xf59e0b
          : 0x38bdf8;
        const tubeGeo = new THREE.TubeGeometry(curve, 32, isThreat ? 0.019 : 0.014, 6, false);
        tubeGeo.computeBoundingSphere();
        const lineMat = new THREE.MeshBasicMaterial({
          color: colorHex,
          transparent: true,
          opacity: isThreat ? 0.58 : 0.32,
        });
        pathwaysGroup.add(new THREE.Mesh(tubeGeo, lineMat));

        const pulseMat = new THREE.MeshBasicMaterial({
          color: isThreat ? 0xf87171 : conn.kind === 'DELEGATION' ? 0xc084fc : 0x67e8f9,
          transparent: true,
          opacity: 0.95,
        });
        const pulseMesh = new THREE.Mesh(pulseGeo, pulseMat);
        pathwaysGroup.add(pulseMesh);

        // Raycastable midpoint proxy so clicking a connection inspects its underlying event
        const proxyGeo = new THREE.SphereGeometry(0.32, 8, 8);
        proxyGeo.computeBoundingSphere();
        const proxyMat = new THREE.MeshBasicMaterial({ visible: false });
        const proxy = new THREE.Mesh(proxyGeo, proxyMat);
        curve.getPointAt(0.5, proxy.position);
        proxy.layers.set(1);
        proxy.userData = {
          kind: 'connection',
          id: conn.id,
          connection: conn,
          name: `${conn.sourceLabel} → ${conn.targetLabel}`,
          subtitle: `${conn.label} · ${conn.provenance}`,
        };
        pathwaysGroup.add(proxy);
        clickableMeshes.push(proxy);
        dynamicClickableMeshes.push(proxy);

        pathways.push({
          connectionId: conn.id,
          agentId: conn.sourceId,
          targetId: conn.targetId,
          curve,
          tubeGeo,
          lineMat,
          pulseMesh,
          pulseMat,
          proxy,
          proxyGeo,
          proxyMat,
          speed: isThreat ? 0.38 : 0.22 + (idx % 3) * 0.06,
          offset: (idx * 0.29) % 1,
          isThreat,
        });
      });

      // Render interactive 3D Threat Indicator Beacons above agents with active incidents
      const beaconCountByAgent = new Map<string, number>();
      currentBeacons.forEach((beacon) => {
        const agVis = agentVisualMap.get(beacon.agentId);
        if (!agVis) return;
        const slot = beaconCountByAgent.get(beacon.agentId) ?? 0;
        beaconCountByAgent.set(beacon.agentId, slot + 1);

        const hex =
          beacon.severity === 'CRITICAL'
            ? 0xef4444
            : beacon.severity === 'HIGH'
            ? 0xf97316
            : 0xf59e0b;
        const mat = new THREE.MeshStandardMaterial({
          color: hex,
          emissive: hex,
          emissiveIntensity: 1.5,
          roughness: 0.2,
          metalness: 0.3,
        });
        const mesh = new THREE.Mesh(beaconGeo, mat);
        mesh.position.set(
          agVis.basePos.x + slot * 0.45,
          agVis.basePos.y + 1.35,
          agVis.basePos.z
        );
        threatBeaconsGroup.add(mesh);

        const proxyMat = new THREE.MeshBasicMaterial({ visible: false });
        const proxy = new THREE.Mesh(beaconProxyGeo, proxyMat);
        proxy.position.copy(mesh.position);
        proxy.layers.set(1);
        proxy.userData = {
          kind: 'threat',
          id: beacon.id,
          beacon,
          name: `${beacon.incidentId} (${beacon.severity})`,
          subtitle: `${beacon.title} · Risk ${beacon.riskScore}/100`,
        };
        threatBeaconsGroup.add(proxy);
        clickableMeshes.push(proxy);
        dynamicClickableMeshes.push(proxy);

        threatBeaconEntries.push({
          beaconId: beacon.id,
          agentId: beacon.agentId,
          mesh,
          mat,
          proxy,
          proxyMat,
        });
      });
    };

    syncEntities();
    syncEntitiesRef.current = syncEntities;

    // =====================================================
    // 5. ATTACK SIMULATION BEAM & SHOCKWAVE SYSTEM
    // =====================================================
    const simGroup = new THREE.Group();
    scene.add(simGroup);

    const simPacketMat = new THREE.MeshBasicMaterial({ color: 0x22d3ee });
    const simPacket = new THREE.Mesh(new THREE.SphereGeometry(0.18, 16, 16), simPacketMat);
    simPacket.visible = false;
    simGroup.add(simPacket);

    const simBeamMat = new THREE.LineBasicMaterial({
      color: 0x22d3ee,
      transparent: true,
      opacity: 0.85,
    });
    const simBeamGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(),
      new THREE.Vector3(),
    ]);
    const simBeamLine = new THREE.Line(simBeamGeo, simBeamMat);
    simBeamLine.visible = false;
    simGroup.add(simBeamLine);

    const shockwaveMat = new THREE.MeshBasicMaterial({
      color: 0xef4444,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0,
    });
    const shockwaveRing = new THREE.Mesh(new THREE.RingGeometry(0.4, 0.62, 48), shockwaveMat);
    shockwaveRing.visible = false;
    simGroup.add(shockwaveRing);

    // =====================================================
    // 6. POINTER RAYCASTING (HOVER & CLICK)
    // =====================================================
    const raycaster = new THREE.Raycaster();
    raycaster.layers.set(1);
    const pointer = new THREE.Vector2();
    let pointerDownPos = { x: 0, y: 0 };
    let lastHoverCheck = 0;

    const updatePointer = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    };

    const onPointerDown = (e: PointerEvent) => {
      pointerDownPos = { x: e.clientX, y: e.clientY };
    };

    const onPointerUp = (e: PointerEvent) => {
      const dist = Math.hypot(e.clientX - pointerDownPos.x, e.clientY - pointerDownPos.y);
      if (dist > 6) return; // Ignore orbit drags
      updatePointer(e);
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(clickableMeshes, false);
      if (hits.length > 0) {
        const data = hits[0].object.userData;
        if (data.kind === 'agent') {
          propsRef.current.onSelectConnection?.(null);
          propsRef.current.onSelectThreatIndicator?.(null);
          propsRef.current.onSelectAgent(data.id);
        } else if (data.kind === 'resource') {
          propsRef.current.onSelectConnection?.(null);
          propsRef.current.onSelectThreatIndicator?.(null);
          propsRef.current.onSelectResource(data.id);
        } else if (data.kind === 'connection') {
          propsRef.current.onSelectThreatIndicator?.(null);
          propsRef.current.onSelectConnection?.(data.connection);
        } else if (data.kind === 'threat') {
          propsRef.current.onSelectConnection?.(null);
          propsRef.current.onSelectThreatIndicator?.(data.beacon);
        } else if (data.kind === 'core') {
          propsRef.current.onSelectAgent(null);
          propsRef.current.onSelectResource(null);
          propsRef.current.onSelectConnection?.(null);
          propsRef.current.onSelectThreatIndicator?.(null);
          propsRef.current.onReturnToUniverse?.();
        }
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      const now = performance.now();
      if (now - lastHoverCheck < 50) return;
      lastHoverCheck = now;
      updatePointer(e);
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(clickableMeshes, false);
      if (hits.length > 0) {
        const data = hits[0].object.userData;
        renderer.domElement.style.cursor = 'pointer';
        setHoveredEntity((prev) =>
          prev &&
          prev.kind === data.kind &&
          prev.name === data.name &&
          prev.subtitle === data.subtitle
            ? prev
            : {
                kind: data.kind,
                name: data.name,
                subtitle: data.subtitle,
              }
        );
      } else {
        renderer.domElement.style.cursor = 'grab';
        setHoveredEntity((prev) => (prev === null ? null : null));
      }
    };

    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('pointermove', onPointerMove);

    // =====================================================
    // 7. RESIZE HANDLER
    // =====================================================
    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', handleResize);

    // Pre-warm shaders on GPU
    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // =====================================================
    // 8. ANIMATION LOOP (With Software-WebGL Pacing)
    // =====================================================
    const startMs = performance.now();
    let prevMs = startMs;
    let frameId = 0;
    let disposed = false;
    let pageHidden = typeof document !== 'undefined' ? document.hidden : false;
    let isIntersecting = true;
    const motionQuery =
      typeof window !== 'undefined' && typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    let prefersReducedMotion = motionQuery?.matches ?? false;
    let sampleFrameCount = 0;
    let sampleWindowStartMs = startMs;
    let sampleTotalFrameMs = 0;

    function pauseAnimationLoop() {
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      frameId = 0;
    }

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (!gl || !gl.fenceSync) {
        frameId = window.setTimeout(cb, 80);
        return;
      }
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed || pageHidden || !isIntersecting) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    const tick = () => {
      if (disposed || pageHidden || !isIntersecting) return;

      const nowMs = performance.now();
      const rawFrameMs = Math.max(0.1, nowMs - prevMs);
      const rawDelta = Math.min(rawFrameMs / 1000, 0.1);
      const delta = prefersReducedMotion ? rawDelta * 0.06 : rawDelta;
      prevMs = nowMs;
      const elapsed = prefersReducedMotion ? 0 : (nowMs - startMs) / 1000;
      const current = propsRef.current;

      sampleFrameCount += 1;
      sampleTotalFrameMs += rawFrameMs;

      // 1. Animate Core geometry
      const corePulse = 1 + Math.sin(elapsed * 2.2) * 0.04;
      nucleusMesh.scale.setScalar(corePulse);
      armorMesh.rotation.y += delta * 0.18;
      armorMesh.rotation.x += delta * 0.07;
      armorEdgeLines.rotation.copy(armorMesh.rotation);

      gyroRing1.rotation.z += delta * 0.42;
      gyroRing1.rotation.y += delta * 0.16;
      gyroRing2.rotation.z -= delta * 0.34;
      gyroRing2.rotation.x += delta * 0.12;
      gyroRing3.rotation.z += delta * 0.22;

      const latestExec = current.latestResponseExecution;
      const demoContainmentActive = Boolean(
        current.activeDemoState?.response_summary?.synthetic_containment_applied &&
          current.activeDemoState?.response_summary?.execution_status === 'SUCCEEDED'
      );
      if (latestExec || demoContainmentActive) {
        responseCoreRing.visible = true;
        const execHex = demoContainmentActive
          ? 0x10b981
          : latestExec?.status === 'SUCCEEDED'
          ? 0x10b981
          : latestExec?.status === 'PARTIAL_FAILURE'
          ? 0xf59e0b
          : 0xef4444;
        responseCoreRingMat.color.setHex(execHex);
        responseCoreRingMat.emissive.setHex(execHex);
        responseCoreRing.rotation.z -= delta * 0.3;
      } else {
        responseCoreRing.visible = false;
      }

      starField.rotation.y += delta * 0.015;
      boundaryGroup.visible = current.layers.trustBoundaries;
      boundaryGroup.rotation.y -= delta * 0.035;

      // 2. Sync agent statuses & real presence activity (never fabricated)
      current.agents.forEach((agent) => {
        const vis = agentVisualMap.get(agent.id);
        if (!vis) return;
        const runtimeMatch = current.runtimeAgents?.find((r) => r.agentId === agent.id);
        const presence = runtimeMatch?.presenceStatus;
        const isBusy = presence === 'BUSY';
        const isInactivePresence =
          presence === 'OFFLINE' || presence === 'SUSPENDED' || presence === 'REVOKED';

        const colorHex = getAgentColor(agent.status);
        vis.coreMat.color.setHex(colorHex);
        vis.coreMat.emissive.setHex(colorHex);
        vis.ringMat.color.setHex(colorHex);
        vis.ringMat.emissive.setHex(colorHex);

        vis.group.position.y =
          vis.basePos.y +
          (isInactivePresence ? 0 : Math.sin(elapsed * 1.4 + vis.phase) * 0.14);
        vis.ringMesh.rotation.z +=
          delta *
          (agent.status === 'quarantined' || isInactivePresence
            ? 0.08
            : isBusy
            ? 1.9
            : 0.75);

        // Show containment cage strictly for actually quarantined/suspended agents
        const isSuspendedInDemo = Boolean(
          current.activeDemoState &&
            current.activeDemoState.synthetic_attacker_agent_ids.includes(agent.id) &&
            agent.status === 'quarantined'
        );
        const isContained = agent.status === 'quarantined' || isSuspendedInDemo;
        vis.containmentCageMesh.visible = isContained;
        if (isContained) {
          vis.containmentCageMesh.rotation.y += delta * 0.35;
          const verifiedByDemo = Boolean(
            current.activeDemoState &&
              current.activeDemoState.synthetic_attacker_agent_ids.includes(agent.id) &&
              current.activeDemoState.response_summary?.verification_passed
          );
          const verifiedByExec =
            (latestExec &&
              latestExec.target.agent_id === agent.id &&
              latestExec.verification.verified) ||
            verifiedByDemo;
          vis.containmentCageMat.color.setHex(verifiedByExec ? 0x10b981 : 0xef4444);
          vis.containmentCageMat.opacity = 0.65 + 0.2 * Math.sin(elapsed * 2.5 + vis.phase);
        }

        const isSelected = current.selectedAgentId === agent.id;
        const haloMat = vis.haloMesh.material as THREE.MeshBasicMaterial;
        haloMat.opacity = isSelected ? 0.9 : isBusy ? 0.25 + 0.12 * Math.sin(elapsed * 4) : 0;
        vis.haloMesh.scale.setScalar(
          isSelected ? 1.15 + Math.sin(elapsed * 4) * 0.06 : isBusy ? 1.08 : 1
        );

        // Stage 4C Behavioral Intelligence outer telemetry ring (zero allocations)
        const behStatus = current.behavioralStatuses?.[agent.id];
        if (behStatus && current.layers.trustBoundaries) {
          const behHex = getBehavioralStatusColor(behStatus);
          vis.behavioralRingMesh.visible = true;
          vis.behavioralRingMat.color.setHex(behHex);
          vis.behavioralRingMat.emissive.setHex(behHex);
          const isElevated =
            behStatus === 'CONFIRMED_VIOLATION' ||
            behStatus === 'HIGH_RISK' ||
            behStatus === 'SUSPICIOUS';
          const pulse = isElevated ? 0.5 + 0.5 * Math.sin(elapsed * 4.2 + vis.phase) : 0;
          vis.behavioralRingMat.emissiveIntensity = isElevated
            ? 0.9 + pulse * 0.85
            : behStatus === 'SYNTHETIC_DEMO_ACTIVITY'
            ? 0.75
            : 0.35;
          vis.behavioralRingMat.opacity = isElevated
            ? 0.65 + pulse * 0.3
            : behStatus === 'COLD_START' || behStatus === 'INSUFFICIENT_DATA'
            ? 0.32
            : 0.55;
          vis.behavioralRingMesh.scale.setScalar(isElevated ? 1.0 + pulse * 0.12 : 1);
          vis.behavioralRingMesh.rotation.z -= delta * (isElevated ? 0.95 : 0.25);
        } else {
          vis.behavioralRingMesh.visible = false;
        }
      });

      // 3. Sync resource halos & decoy shimmer
      current.resources.forEach((res) => {
        const vis = resourceVisualMap.get(res.id);
        if (!vis) return;
        vis.group.rotation.y += delta * (vis.isDecoy ? 0.55 : 0.15);
        const isSelected = current.selectedResourceId === res.id;
        const haloMat = vis.haloMesh.material as THREE.MeshBasicMaterial;
        haloMat.opacity = isSelected ? 0.9 : 0;
      });

      // 4. Update Pathway Visibility, Threat Beacons & Traveling Data Pulses
      const hasAgentFocus = Boolean(current.selectedAgentId);
      const hasResourceFocus = Boolean(current.selectedResourceId);

      pathways.forEach((p) => {
        const isThreatPath = p.isThreat;
        const showLayer = isThreatPath
          ? current.layers.threatVectors
          : current.layers.dataPathways;

        const isSelectedConn = current.selectedConnectionId === p.connectionId;
        const matchesSelection =
          isSelectedConn ||
          (!hasAgentFocus && !hasResourceFocus) ||
          p.agentId === current.selectedAgentId ||
          p.targetId === current.selectedAgentId ||
          p.targetId === current.selectedResourceId;

        p.lineMat.visible = showLayer;
        p.pulseMesh.visible = showLayer && matchesSelection;

        if (showLayer) {
          p.lineMat.opacity = isSelectedConn
            ? 0.95
            : matchesSelection
            ? isThreatPath
              ? 0.72
              : 0.42
            : 0.06;
          if (matchesSelection) {
            const t = (elapsed * p.speed + p.offset) % 1;
            p.curve.getPointAt(t, _curvePoint);
            p.pulseMesh.position.copy(_curvePoint);
          }
        }
      });

      // Animate 3D Threat Indicator Beacons
      threatBeaconEntries.forEach((b, idx) => {
        b.mesh.visible = current.layers.threatVectors;
        if (!b.mesh.visible) return;
        b.mesh.rotation.y += delta * 1.6;
        const isSelectedBeacon = current.selectedThreatBeaconId === b.beaconId;
        b.mesh.scale.setScalar(isSelectedBeacon ? 1.35 : 1 + Math.sin(elapsed * 3.5 + idx) * 0.1);
      });

      // 5. Attack Simulation Beam & Barrier Shatter (zero per-frame allocations)
      if (current.activeSimulation) {
        const { scenario, stepIndex } = current.activeSimulation;
        const srcVis = agentVisualMap.get(scenario.agentId);
        const dstVis = resourceVisualMap.get(scenario.resourceId);

        if (srcVis || dstVis) {
          const startPos = srcVis ? srcVis.group.position : _fallbackStart;
          const endPos = dstVis ? dstVis.group.position : _fallbackEnd;
          const coreCenter = _vec3.set(0, 0, 0);
          const isBlocked = scenario.verdict !== 'authorized';

          simBeamLine.visible = true;
          simPacket.visible = true;

          const colorHex =
            stepIndex >= 2 && isBlocked
              ? 0xef4444
              : scenario.verdict === 'authorized' && stepIndex >= 3
              ? 0x10b981
              : 0x22d3ee;

          simBeamMat.color.setHex(colorHex);
          simPacketMat.color.setHex(colorHex);

          const beamPosAttr = simBeamGeo.attributes.position as THREE.BufferAttribute;

          if (stepIndex === 0) {
            const t = (elapsed * 1.4) % 1;
            simPacket.position.lerpVectors(startPos, coreCenter, t);
            beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
            beamPosAttr.setXYZ(1, simPacket.position.x, simPacket.position.y, simPacket.position.z);
            shockwaveRing.visible = false;
          } else if (stepIndex === 1 || (stepIndex === 2 && isBlocked)) {
            _tmpVecA.copy(startPos).normalize();
            simPacket.position.copy(coreCenter).addScaledVector(_tmpVecA, 1.9);
            beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
            beamPosAttr.setXYZ(1, simPacket.position.x, simPacket.position.y, simPacket.position.z);
            shockwaveRing.visible = isBlocked && stepIndex === 2;
            if (shockwaveRing.visible) {
              shockwaveRing.position.copy(simPacket.position);
              shockwaveRing.lookAt(startPos);
              const s = 1 + ((elapsed * 3) % 2.4);
              shockwaveRing.scale.setScalar(s);
              shockwaveMat.opacity = Math.max(0, 1 - s / 3.4);
            }
          } else if (isBlocked) {
            _tmpVecA.copy(startPos).normalize().multiplyScalar(2.4);
            simPacket.position.copy(_tmpVecA);
            beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
            beamPosAttr.setXYZ(1, _tmpVecA.x, _tmpVecA.y, _tmpVecA.z);
            shockwaveRing.visible = true;
            shockwaveRing.position.copy(_tmpVecA);
            shockwaveRing.lookAt(startPos);
            const s = 1 + ((elapsed * 2.4) % 2.8);
            shockwaveRing.scale.setScalar(s);
            shockwaveMat.opacity = Math.max(0, 0.85 - s / 3.6);
          } else {
            const t = (elapsed * 1.2) % 1;
            simPacket.position.lerpVectors(coreCenter, endPos, t);
            beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
            beamPosAttr.setXYZ(1, endPos.x, endPos.y, endPos.z);
            shockwaveRing.visible = false;
          }

          beamPosAttr.needsUpdate = true;
        }
      } else if (
        current.activeDemoState &&
        current.activeDemoState.status !== 'RESET' &&
        current.activeDemoState.timeline.length > 0
      ) {
        const demo = current.activeDemoState;
        const latestEntry = demo.timeline[demo.timeline.length - 1];
        const attackerId = demo.synthetic_attacker_agent_ids[0];
        const srcVis = attackerId ? agentVisualMap.get(attackerId) : undefined;
        const startPos = srcVis ? srcVis.group.position : _fallbackStart;
        const coreCenter = _vec3.set(0, 0, 0);
        const speedMult = demo.playback_speed || 1;
        const beamPosAttr = simBeamGeo.attributes.position as THREE.BufferAttribute;

        if (
          latestEntry.execution_status === 'NOT_TRIGGERED' ||
          latestEntry.execution_status === 'NOT_APPLICABLE' ||
          latestEntry.execution_status === 'INCOMPLETE' ||
          latestEntry.execution_status === 'FAILED'
        ) {
          simBeamLine.visible = false;
          simPacket.visible = false;
          shockwaveRing.visible = false;
        } else if (latestEntry.execution_status === 'BLOCKED') {
          // Stopped honestly at Trust Boundary with crimson shockwave ripple
          simBeamLine.visible = true;
          simPacket.visible = true;
          simBeamMat.color.setHex(0xef4444);
          simPacketMat.color.setHex(0xef4444);
          _tmpVecA.copy(startPos).normalize().multiplyScalar(2.35);
          simPacket.position.copy(_tmpVecA);
          beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
          beamPosAttr.setXYZ(1, _tmpVecA.x, _tmpVecA.y, _tmpVecA.z);
          beamPosAttr.needsUpdate = true;
          shockwaveRing.visible = true;
          shockwaveRing.position.copy(_tmpVecA);
          shockwaveRing.lookAt(startPos);
          const s = 1 + ((elapsed * 2.4 * speedMult) % 2.6);
          shockwaveRing.scale.setScalar(s);
          shockwaveMat.color.setHex(0xef4444);
          shockwaveMat.opacity = Math.max(0, 0.85 - s / 3.4);
        } else if (
          latestEntry.stage === 'PROOFLOOP_VERIFICATION' ||
          latestEntry.stage === 'ORACLE_ZERO_EVIDENCE' ||
          latestEntry.stage === 'FINAL_VERDICT' ||
          latestEntry.stage === 'RESPONSE_EXECUTION'
        ) {
          // Cryptographic verification / containment pulse radiating cleanly from core
          simBeamLine.visible = true;
          simPacket.visible = true;
          const okColor =
            latestEntry.stage === 'RESPONSE_EXECUTION' ||
            demo.verdict.outcome === 'ATTACK_CONTAINED_AND_VERIFIED' ||
            demo.verdict.outcome === 'ATTACK_BLOCKED_AND_VERIFIED'
              ? 0x10b981
              : 0x38bdf8;
          simBeamMat.color.setHex(okColor);
          simPacketMat.color.setHex(okColor);
          const t = (elapsed * 1.1 * speedMult) % 1;
          simPacket.position.lerpVectors(coreCenter, startPos, t);
          beamPosAttr.setXYZ(0, coreCenter.x, coreCenter.y, coreCenter.z);
          beamPosAttr.setXYZ(1, startPos.x, startPos.y, startPos.z);
          beamPosAttr.needsUpdate = true;
          shockwaveRing.visible = false;
        } else {
          // Active inspection pulse traveling toward core
          simBeamLine.visible = true;
          simPacket.visible = true;
          const colorHex =
            latestEntry.stage === 'ATTACK_INITIATION' ||
            latestEntry.stage === 'THREAT_DETECTION'
              ? 0xf59e0b
              : 0x22d3ee;
          simBeamMat.color.setHex(colorHex);
          simPacketMat.color.setHex(colorHex);
          const t = (elapsed * 1.25 * speedMult) % 1;
          simPacket.position.lerpVectors(startPos, coreCenter, t);
          beamPosAttr.setXYZ(0, startPos.x, startPos.y, startPos.z);
          beamPosAttr.setXYZ(1, simPacket.position.x, simPacket.position.y, simPacket.position.z);
          beamPosAttr.needsUpdate = true;
          shockwaveRing.visible = false;
        }
      } else {
        simBeamLine.visible = false;
        simPacket.visible = false;
        shockwaveRing.visible = false;
      }

      // 6. Smooth Camera Choreography (zero per-frame allocations)
      if (cameraTransitionActiveRef.current) {
        if (current.selectedAgentId) {
          const vis = agentVisualMap.get(current.selectedAgentId);
          if (vis) {
            _targetLook.copy(vis.group.position).multiplyScalar(0.55);
            _targetCam
              .copy(vis.group.position)
              .normalize()
              .multiplyScalar(11.5)
              .add(_camOffsetAgent);
          }
        } else if (current.selectedResourceId) {
          const vis = resourceVisualMap.get(current.selectedResourceId);
          if (vis) {
            _targetLook.copy(vis.group.position).multiplyScalar(0.5);
            _targetCam
              .copy(vis.group.position)
              .normalize()
              .multiplyScalar(10.5)
              .add(_camOffsetResource);
          }
        } else if (current.activeModule === 'simulation') {
          _targetLook.set(0, 0, 0);
          _targetCam.set(0, 4.2, 13.8);
        } else if (current.cameraPreset === 'top') {
          _targetLook.set(0, 0, 0);
          _targetCam.set(0, 16.5, 0.5);
        } else if (current.cameraPreset === 'core') {
          _targetLook.set(0, 0, 0);
          _targetCam.set(3.8, 2.1, 6.2);
        } else if (current.cameraPreset === 'horizon') {
          _targetLook.set(0, 0.3, 0);
          _targetCam.set(11.5, 1.2, 9.2);
        } else {
          // Default Monumental Orbital View
          _targetLook.set(0, 0, 0);
          _targetCam.set(0, 4.8, 14.8);
        }

        camera.position.x = THREE.MathUtils.damp(camera.position.x, _targetCam.x, 4.5, delta);
        camera.position.y = THREE.MathUtils.damp(camera.position.y, _targetCam.y, 4.5, delta);
        camera.position.z = THREE.MathUtils.damp(camera.position.z, _targetCam.z, 4.5, delta);

        controls.target.x = THREE.MathUtils.damp(controls.target.x, _targetLook.x, 5.0, delta);
        controls.target.y = THREE.MathUtils.damp(controls.target.y, _targetLook.y, 5.0, delta);
        controls.target.z = THREE.MathUtils.damp(controls.target.z, _targetLook.z, 5.0, delta);

        if (camera.position.distanceTo(_targetCam) < 0.08) {
          cameraTransitionActiveRef.current = false;
        }
      }

      controls.autoRotate =
        !isSoftwareGl &&
        !prefersReducedMotion &&
        current.layers.autoRotate &&
        !current.selectedAgentId &&
        !current.selectedResourceId &&
        current.activeModule !== 'simulation';
      controls.autoRotateSpeed = 0.48;
      controls.update();

      // 7. Project 3D coordinates directly into DOM spatial labels (zero React re-renders!)
      const canvasW = renderer.domElement.clientWidth;
      const canvasH = renderer.domElement.clientHeight;
      const showLabels =
        !current.zenMode &&
        (current.activeModule === 'nexus' ||
          current.activeModule === 'agents' ||
          current.activeModule === 'simulation');

      current.agents.forEach((agent) => {
        const el = labelRefs.current.get(agent.id);
        const vis = agentVisualMap.get(agent.id);
        if (!el || !vis) return;
        if (!showLabels) {
          el.style.opacity = '0';
          return;
        }
        _vec3.copy(vis.group.position);
        _vec3.y += 0.92;
        _vec3.project(camera);
        if (_vec3.z > 1) {
          el.style.opacity = '0';
          return;
        }
        const sx = (_vec3.x * 0.5 + 0.5) * canvasW;
        const sy = (-_vec3.y * 0.5 + 0.5) * canvasH;
        el.style.opacity = '1';
        el.style.transform = `translate3d(${sx}px, ${sy}px, 0) translate(-50%, -100%)`;
      });

      current.resources.forEach((res) => {
        const el = labelRefs.current.get(res.id);
        const vis = resourceVisualMap.get(res.id);
        if (!el || !vis) return;
        if (!showLabels) {
          el.style.opacity = '0';
          return;
        }
        _vec3.copy(vis.group.position);
        _vec3.y += 0.85;
        _vec3.project(camera);
        if (_vec3.z > 1) {
          el.style.opacity = '0';
          return;
        }
        const sx = (_vec3.x * 0.5 + 0.5) * canvasW;
        const sy = (-_vec3.y * 0.5 + 0.5) * canvasH;
        el.style.opacity = '0.88';
        el.style.transform = `translate3d(${sx}px, ${sy}px, 0) translate(-50%, -100%)`;
      });

      renderer.render(scene, camera);

      // Unified low-frequency (1.5s) averaged frame telemetry + adaptive quality controller
      if (nowMs - sampleWindowStartMs >= 1500 && typeof window !== 'undefined') {
        const windowElapsedSec = Math.max(0.1, (nowMs - sampleWindowStartMs) / 1000);
        const fpsEstimate = Math.min(240, Math.round((sampleFrameCount / windowElapsedSec) * 10) / 10);
        const avgFrameMs = Math.round((sampleTotalFrameMs / Math.max(1, sampleFrameCount)) * 100) / 100;

        // Auto-adapt graphics tier if frame budget is repeatedly missed
        if (avgFrameMs > 45 && currentQualityLevel !== 'LOW-END') {
          const downgradeMap: Record<GraphicsQualityLevel, GraphicsQualityLevel> = {
            ULTRA: 'HIGH',
            HIGH: 'BALANCED',
            BALANCED: 'PERFORMANCE',
            PERFORMANCE: 'LOW-END',
            'LOW-END': 'LOW-END',
          };
          currentQualityLevel = downgradeMap[currentQualityLevel];
          qualityConfig = QUALITY_CONFIGS[currentQualityLevel];
          renderer.setPixelRatio(
            isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, qualityConfig.maxPixelRatio)
          );
          starGeo.setDrawRange(0, qualityConfig.particleCount);
        }

        const win = window as unknown as {
          __TRUSTFABRIC_THREE_TELEMETRY__?: {
            webgl_available: boolean;
            is_software_gl: boolean;
            quality_level: GraphicsQualityLevel;
            fps_estimate: number;
            measured_fps: number;
            frame_time_avg_ms: number;
            avg_frame_time_ms: number;
            geometries_in_memory: number;
            geometries: number;
            textures_in_memory: number;
            textures: number;
            draw_calls: number;
            triangles: number;
            reduced_motion: boolean;
            updated_at: string;
          };
        };
        win.__TRUSTFABRIC_THREE_TELEMETRY__ = {
          webgl_available: true,
          is_software_gl: isSoftwareGl,
          quality_level: currentQualityLevel,
          fps_estimate: Math.round(fpsEstimate),
          measured_fps: fpsEstimate,
          frame_time_avg_ms: avgFrameMs,
          avg_frame_time_ms: avgFrameMs,
          geometries_in_memory: renderer.info.memory.geometries,
          geometries: renderer.info.memory.geometries,
          textures_in_memory: renderer.info.memory.textures,
          textures: renderer.info.memory.textures,
          draw_calls: renderer.info.render.calls,
          triangles: renderer.info.render.triangles,
          reduced_motion: prefersReducedMotion,
          updated_at: new Date().toISOString(),
        };
        sampleFrameCount = 0;
        sampleTotalFrameMs = 0;
        sampleWindowStartMs = nowMs;
      }

      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    };

    const resumeAnimationLoop = () => {
      if (!disposed && !pageHidden && isIntersecting) {
        pauseAnimationLoop();
        prevMs = performance.now();
        sampleWindowStartMs = prevMs;
        sampleFrameCount = 0;
        sampleTotalFrameMs = 0;
        tick();
      }
    };

    const onVisibilityChange = () => {
      pageHidden = typeof document !== 'undefined' ? document.hidden : false;
      if (pageHidden) {
        pauseAnimationLoop();
      } else {
        resumeAnimationLoop();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    const onMotionPreferenceChange = (e: MediaQueryListEvent) => {
      prefersReducedMotion = e.matches;
    };
    motionQuery?.addEventListener('change', onMotionPreferenceChange);

    let intersectionObserver: IntersectionObserver | null = null;
    if (typeof IntersectionObserver === 'function') {
      intersectionObserver = new IntersectionObserver(
        (entries) => {
          const entry = entries[0];
          if (!entry) return;
          isIntersecting = entry.isIntersecting;
          if (!isIntersecting) {
            pauseAnimationLoop();
          } else {
            resumeAnimationLoop();
          }
        },
        { threshold: 0.01 }
      );
      intersectionObserver.observe(container);
    }

    resumeAnimationLoop();

    return () => {
      syncEntitiesRef.current = null;
      disposed = true;
      pauseAnimationLoop();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      motionQuery?.removeEventListener('change', onMotionPreferenceChange);
      intersectionObserver?.disconnect();
      window.removeEventListener('resize', handleResize);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      for (const vis of agentVisualMap.values()) {
        disposeObjectGroup(vis.group);
      }
      for (const vis of resourceVisualMap.values()) {
        disposeObjectGroup(vis.group);
      }
      pathways.forEach((p) => {
        p.tubeGeo.dispose();
        p.lineMat.dispose();
        p.pulseMat.dispose();
        p.proxyGeo.dispose();
        p.proxyMat.dispose();
      });
      threatBeaconEntries.forEach((b) => {
        b.mat.dispose();
        b.proxyMat.dispose();
      });
      disposeObjectGroup(coreGroup);
      disposeObjectGroup(boundaryGroup);
      disposeObjectGroup(simGroup);
      controls.dispose();
      envTarget.dispose();
      starGeo.dispose();
      starMat.dispose();
      pulseGeo.dispose();
      beaconGeo.dispose();
      beaconProxyGeo.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  useEffect(() => {
    syncEntitiesRef.current?.();
  }, [agents, resources, universeConnections, threatBeacons, behavioralStatuses]);

  const isBackgroundDimmed =
    activeModule !== 'nexus' && activeModule !== 'agents' && activeModule !== 'simulation';
  const hasAnyFocus = Boolean(
    selectedAgentId || selectedResourceId || selectedConnectionId || selectedThreatBeaconId
  );

  return (
    <div className="fixed inset-0 z-0 overflow-hidden bg-[#05070B]">
      {/* Dedicated WebGL Mount Container */}
      <div ref={mountRef} className="w-full h-full" />

      {/* Subtle atmospheric dim when operating inside focused 2D/Spatial Labs */}
      <div
        className={`pointer-events-none fixed inset-0 transition-opacity duration-500 ${
          isBackgroundDimmed ? 'opacity-75 bg-[#05070B]/80' : 'opacity-0'
        }`}
      />

      {/* Projected 3D Spatial Labels (Agents & Resources) */}
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        {agents.map((agent) => {
          const isSelected = selectedAgentId === agent.id;
          const runtimeMatch = runtimeAgents.find((r) => r.agentId === agent.id);
          const accentText =
            agent.status === 'quarantined'
              ? 'text-rose-400'
              : agent.status === 'suspicious'
              ? 'text-amber-300'
              : agent.status === 'elevated'
              ? 'text-indigo-300'
              : 'text-cyan-300';
          return (
            <div
              key={agent.id}
              ref={(el) => {
                if (el) labelRefs.current.set(agent.id, el);
                else labelRefs.current.delete(agent.id);
              }}
              className="fixed top-0 left-0 transition-opacity duration-150 will-change-transform"
              style={{ opacity: 0 }}
            >
              <button
                type="button"
                onClick={() => onSelectAgent(agent.id)}
                className={`pointer-events-auto px-2.5 py-1 rounded-md text-left border transition-colors ${
                  isSelected
                    ? 'bg-slate-900/95 border-cyan-400/70 shadow-lg shadow-cyan-950/50'
                    : 'bg-[#080C15]/80 border-slate-700/40 hover:border-cyan-400/50'
                }`}
              >
                <div className="flex items-center gap-2 whitespace-nowrap">
                  <span className={`text-[11px] font-medium tracking-tight ${accentText}`}>
                    {agent.name}
                  </span>
                  {runtimeMatch?.presenceStatus && (
                    <span
                      className={`text-[9px] font-mono-tech uppercase ${
                        runtimeMatch.presenceStatus === 'BUSY'
                          ? 'text-cyan-300'
                          : runtimeMatch.presenceStatus === 'ONLINE'
                          ? 'text-emerald-400'
                          : 'text-rose-400'
                      }`}
                    >
                      {runtimeMatch.presenceStatus}
                    </span>
                  )}
                  <span className="text-[10px] font-mono-tech text-slate-400 tabular-nums">
                    {agent.trustScore}%
                  </span>
                </div>
              </button>
            </div>
          );
        })}

        {resources.map((res) => {
          const isSelected = selectedResourceId === res.id;
          return (
            <div
              key={res.id}
              ref={(el) => {
                if (el) labelRefs.current.set(res.id, el);
                else labelRefs.current.delete(res.id);
              }}
              className="fixed top-0 left-0 transition-opacity duration-150 will-change-transform"
              style={{ opacity: 0 }}
            >
              <button
                type="button"
                onClick={() => onSelectResource(res.id)}
                className={`pointer-events-auto px-2 py-0.5 rounded text-left border transition-colors ${
                  isSelected
                    ? 'bg-slate-900/95 border-violet-400/70'
                    : res.isDecoy
                    ? 'bg-rose-950/75 border-rose-500/40 hover:border-rose-400'
                    : 'bg-[#080C15]/70 border-slate-800/70 hover:border-slate-500/60'
                }`}
              >
                <div className="flex items-center gap-1.5 whitespace-nowrap">
                  <span
                    className={`text-[10px] font-medium ${
                      res.isDecoy ? 'text-rose-300' : 'text-slate-300'
                    }`}
                  >
                    {res.name}
                  </span>
                </div>
              </button>
            </div>
          );
        })}
      </div>

      {/* Hover Micro-Tooltip (visible across Command Center & Agent Universe) */}
      {hoveredEntity && !zenMode && (activeModule === 'nexus' || activeModule === 'agents') && (
        <div className="pointer-events-none fixed bottom-24 left-1/2 -translate-x-1/2 px-3.5 py-1.5 rounded-lg obsidian-panel text-xs flex items-center gap-2.5 z-20">
          <span className="font-medium text-cyan-300">{hoveredEntity.name}</span>
          <span className="text-slate-500" aria-hidden="true">
            ·
          </span>
          <span className="text-slate-300">{hoveredEntity.subtitle}</span>
        </div>
      )}

      {/* Return to Complete Universe Control whenever focused on a node, connection, or threat */}
      {hasAnyFocus && !zenMode && (activeModule === 'nexus' || activeModule === 'agents') && (
        <div className="fixed top-20 left-1/2 -translate-x-1/2 z-30">
          <button
            type="button"
            onClick={() => {
              onSelectAgent(null);
              onSelectResource(null);
              onSelectConnection?.(null);
              onSelectThreatIndicator?.(null);
              onReturnToUniverse?.();
            }}
            className="pointer-events-auto px-3.5 py-1.5 rounded-lg obsidian-glass border border-cyan-400/45 text-xs font-medium text-cyan-200 hover:bg-cyan-950/60 transition-colors whitespace-nowrap"
          >
            Return to Complete Universe
          </button>
        </div>
      )}

      {/* Graceful 2D Spatial Constellation Fallback when WebGL is unavailable */}
      {webglUnavailable && (
        <div
          className="fixed inset-0 flex items-center justify-center bg-[#05070B] p-6 z-10"
          role="region"
          aria-label="2D Agent Universe Fallback"
        >
          <div className="obsidian-glass rounded-2xl p-6 max-w-2xl w-full space-y-4 border border-slate-800">
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-[11px] font-mono-tech text-cyan-400 uppercase">
                  2D Spatial Fallback · WebGL Unavailable
                </p>
                <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                  TrustFabric Nexus Agent Constellation
                </h2>
              </div>
              {hasAnyFocus && (
                <button
                  type="button"
                  onClick={() => {
                    onSelectAgent(null);
                    onSelectResource(null);
                    onSelectConnection?.(null);
                    onSelectThreatIndicator?.(null);
                    onReturnToUniverse?.();
                  }}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-200"
                >
                  Return to Universe
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {agents.map((ag) => (
                <button
                  key={ag.id}
                  type="button"
                  onClick={() => onSelectAgent(ag.id)}
                  className={`p-3 rounded-xl border text-left transition-colors ${
                    selectedAgentId === ag.id
                      ? 'bg-cyan-950/60 border-cyan-400/70'
                      : 'bg-slate-900/70 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-100">{ag.name}</span>
                    <span className="font-mono-tech text-cyan-300 tabular-nums">
                      {ag.trustScore}%
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    {ag.id} · {ag.role} · {ag.status}
                  </div>
                </button>
              ))}
            </div>
            {activeDemoState && activeDemoState.status !== 'RESET' && (
              <div className="p-3 rounded-xl bg-slate-900/90 border border-cyan-500/35 text-xs flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono-tech text-cyan-300">
                    Signature Demo · {activeDemoState.run_id} · {activeDemoState.status}
                  </div>
                  <div className="text-slate-300 truncate mt-0.5">
                    {activeDemoState.verdict.outcome || activeDemoState.current_stage || 'INITIALIZING'}
                  </div>
                </div>
                <span className="font-mono-tech text-slate-400 shrink-0 tabular-nums">
                  {activeDemoState.timeline.length}/{activeDemoState.total_stages} stages
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* WebGL Context Loss Fallback */}
      {contextLost && (
        <div className="fixed inset-0 flex items-center justify-center bg-[#05070B] z-50">
          <div className="obsidian-glass px-6 py-5 rounded-xl text-center max-w-md">
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Spatial Viewport Reinitializing
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              WebGL context was suspended by the host graphics driver. Attempting automatic restoration.
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
