import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import type {
  AgentCryptographicIdentitySummaryOut,
  AgentMessageRoutingRecordOut,
} from '../../types/api';
import { detectWebGLSupport } from './NexusCoreScene';

interface AgentTrustGraph3DProps {
  identities: AgentCryptographicIdentitySummaryOut[];
  messages: AgentMessageRoutingRecordOut[];
  selectedAgentId: string | null;
  onSelectAgent?: (agentId: string) => void;
}

type EdgeVisualCategory =
  | 'VERIFIED_COMMUNICATION'
  | 'RESTRICTED_COMMUNICATION'
  | 'REJECTED_COMMUNICATION'
  | 'SYNTHETIC_SIMULATION';

function classifyEdgeVisual(msg: AgentMessageRoutingRecordOut): {
  category: EdgeVisualCategory;
  colorHex: number;
  label: string;
} {
  if (msg.is_synthetic_demo) {
    return {
      category: 'SYNTHETIC_SIMULATION',
      colorHex: 0xa855f7,
      label: 'SYNTHETIC SIMULATION',
    };
  }
  if (msg.status === 'DELIVERED') {
    return {
      category: 'VERIFIED_COMMUNICATION',
      colorHex: 0x10b981,
      label: 'VERIFIED COMMUNICATION',
    };
  }
  if (msg.status === 'DELIVERED_WITH_RESTRICTIONS') {
    return {
      category: 'RESTRICTED_COMMUNICATION',
      colorHex: 0xf59e0b,
      label: 'RESTRICTED COMMUNICATION',
    };
  }
  return {
    category: 'REJECTED_COMMUNICATION',
    colorHex: 0xf43f5e,
    label: 'REJECTED COMMUNICATION',
  };
}

export const AgentTrustGraph3D: React.FC<AgentTrustGraph3DProps> = React.memo(({
  identities,
  messages,
  selectedAgentId,
  onSelectAgent,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [webglStatus] = useState(() => detectWebGLSupport());
  const [hoveredAgentId, setHoveredAgentId] = useState<string | null>(null);

  const visibleCorridors = useMemo(() => {
    const dedup = new Map<string, AgentMessageRoutingRecordOut>();
    for (const m of messages.slice(0, 24)) {
      const key = `${m.sender_agent_id}->${m.receiver_agent_id}:${m.status}:${m.is_synthetic_demo ? 's' : 'o'}`;
      if (!dedup.has(key)) {
        dedup.set(key, m);
      }
    }
    return Array.from(dedup.values()).slice(0, 14);
  }, [messages]);

  useEffect(() => {
    if (!webglStatus.supported || !containerRef.current) return;
    const container = containerRef.current;

    const width = Math.max(320, container.clientWidth || 640);
    const height = Math.max(260, container.clientHeight || 320);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color('#020617');
    scene.fog = new THREE.FogExp2('#020617', 0.045);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0, 6.2, 11.2);

    const renderer = new THREE.WebGLRenderer({
      antialias: !webglStatus.isSoftwareGl,
      powerPreference: webglStatus.isSoftwareGl ? 'low-power' : 'high-performance',
    });
    renderer.setSize(width, height);
    renderer.setPixelRatio(
      Math.min(window.devicePixelRatio || 1, webglStatus.isSoftwareGl ? 1 : 1.75)
    );
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.05;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    container.replaceChildren();
    container.appendChild(renderer.domElement);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envTarget = pmremGenerator.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    roomEnv.dispose();

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.07;
    controls.maxDistance = 18;
    controls.minDistance = 5;
    controls.maxPolarAngle = Math.PI * 0.48;

    const disposables: Array<{ dispose: () => void }> = [];

    // Subtle ground reference grid ring
    const gridHelper = new THREE.GridHelper(12, 16, 0x1e293b, 0x0f172a);
    gridHelper.position.y = -0.95;
    scene.add(gridHelper);
    disposables.push(gridHelper.geometry);
    if (Array.isArray(gridHelper.material)) {
      disposables.push(...gridHelper.material);
    } else {
      disposables.push(gridHelper.material);
    }

    // Node geometry & placement around trust ring
    const agentMeshes: Array<{
      agentId: string;
      mesh: THREE.Mesh;
      ring: THREE.Mesh;
      pos: THREE.Vector3;
    }> = [];
    const posMap = new Map<string, THREE.Vector3>();

    const sphereGeo = new THREE.SphereGeometry(0.46, 28, 28);
    const ringGeo = new THREE.TorusGeometry(0.68, 0.035, 12, 48);
    disposables.push(sphereGeo, ringGeo);

    const nodeCount = Math.max(1, identities.length);
    identities.forEach((ident, idx) => {
      const angle = (idx / nodeCount) * Math.PI * 2 - Math.PI / 2;
      const radius = nodeCount <= 2 ? 2.8 : 4.1;
      const pos = new THREE.Vector3(
        Math.cos(angle) * radius,
        0.15 * Math.sin(idx * 1.3),
        Math.sin(angle) * radius
      );
      posMap.set(ident.agent_id, pos);

      const isHealthyKey =
        ident.agent_status === 'ACTIVE' && ident.active_key_status === 'ACTIVE';
      const isSelected = ident.agent_id === selectedAgentId;

      const nodeColor = isSelected
        ? 0x38bdf8
        : isHealthyKey
        ? 0x22d3ee
        : 0xf43f5e;

      const nodeMat = new THREE.MeshStandardMaterial({
        color: nodeColor,
        roughness: 0.25,
        metalness: 0.55,
        emissive: new THREE.Color(nodeColor),
        emissiveIntensity: isSelected ? 0.5 : 0.22,
      });
      const ringMat = new THREE.MeshStandardMaterial({
        color: isHealthyKey ? 0x10b981 : 0xf43f5e,
        roughness: 0.35,
        metalness: 0.65,
        emissive: new THREE.Color(isHealthyKey ? 0x059669 : 0xe11d48),
        emissiveIntensity: 0.3,
      });
      disposables.push(nodeMat, ringMat);

      const mesh = new THREE.Mesh(sphereGeo, nodeMat);
      mesh.position.copy(pos);
      mesh.userData = { agentId: ident.agent_id };
      scene.add(mesh);

      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.position.copy(pos);
      ring.rotation.x = Math.PI / 2;
      scene.add(ring);

      agentMeshes.push({ agentId: ident.agent_id, mesh, ring, pos });
    });

    // Build curved trust corridors and traveling packet markers
    const packetTracks: Array<{
      curve: THREE.QuadraticBezierCurve3;
      pulse: THREE.Mesh;
      phase: number;
      speed: number;
    }> = [];
    const pulseGeo = new THREE.SphereGeometry(0.11, 12, 12);
    disposables.push(pulseGeo);

    visibleCorridors.forEach((msg, idx) => {
      const start = posMap.get(msg.sender_agent_id);
      const end = posMap.get(msg.receiver_agent_id);
      if (!start || !end || start.equals(end)) return;

      const { colorHex } = classifyEdgeVisual(msg);
      const mid = start
        .clone()
        .add(end)
        .multiplyScalar(0.5)
        .add(new THREE.Vector3(0, 1.15 + (idx % 3) * 0.38, 0));

      const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
      const tubeGeo = new THREE.TubeGeometry(curve, 28, 0.035, 8, false);
      const tubeMat = new THREE.MeshStandardMaterial({
        color: colorHex,
        roughness: 0.3,
        metalness: 0.4,
        emissive: new THREE.Color(colorHex),
        emissiveIntensity: 0.35,
        transparent: true,
        opacity: 0.85,
      });
      disposables.push(tubeGeo, tubeMat);
      scene.add(new THREE.Mesh(tubeGeo, tubeMat));

      const pulseMat = new THREE.MeshBasicMaterial({ color: colorHex });
      disposables.push(pulseMat);
      const pulse = new THREE.Mesh(pulseGeo, pulseMat);
      scene.add(pulse);

      packetTracks.push({
        curve,
        pulse,
        phase: (idx * 0.23) % 1,
        speed: msg.decision === 'ALLOW' ? 0.32 : 0.16,
      });
    });

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    let lastHoverCheck = 0;
    const handlePointerMove = (e: PointerEvent) => {
      const now = performance.now();
      if (now - lastHoverCheck < 50) return;
      lastHoverCheck = now;
      const rect = renderer.domElement.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(
        agentMeshes.map((a) => a.mesh),
        false
      );
      const nextHitId = (hits[0]?.object?.userData?.agentId as string | undefined) ?? null;
      setHoveredAgentId((prev) => (prev === nextHitId ? prev : nextHitId));
      renderer.domElement.style.cursor = nextHitId ? 'pointer' : 'grab';
    };

    const handleClick = (e: MouseEvent) => {
      if (!onSelectAgent) return;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(
        agentMeshes.map((a) => a.mesh),
        false
      );
      const hitId = hits[0]?.object?.userData?.agentId as string | undefined;
      if (hitId) onSelectAgent(hitId);
    };

    renderer.domElement.addEventListener('pointermove', handlePointerMove);
    renderer.domElement.addEventListener('click', handleClick);

    const resizeObserver = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const w = Math.max(320, Math.floor(entry.contentRect.width));
      const h = Math.max(260, Math.floor(entry.contentRect.height));
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    let rafId = 0;
    let timerId: number | null = null;
    let disposed = false;
    let pageHidden = typeof document !== 'undefined' ? document.hidden : false;
    let isIntersecting = true;
    const motionQuery =
      typeof window !== 'undefined' && typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    let prefersReducedMotion = motionQuery?.matches ?? false;
    let lastTime = performance.now();

    const cancelScheduledFrame = () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };

    const stepFrame = () => {
      if (disposed || pageHidden || !isIntersecting) return;
      const now = performance.now();
      const rawDt = Math.min(0.05, (now - lastTime) / 1000);
      const dt = prefersReducedMotion ? rawDt * 0.05 : rawDt;
      lastTime = now;

      for (const item of agentMeshes) {
        item.ring.rotation.z += dt * 0.45;
      }
      for (const track of packetTracks) {
        track.phase = (track.phase + dt * track.speed) % 1;
        track.curve.getPoint(track.phase, track.pulse.position);
      }
      controls.update();
      renderer.render(scene, camera);

      if (webglStatus.isSoftwareGl) {
        timerId = window.setTimeout(stepFrame, 60);
      } else {
        rafId = window.requestAnimationFrame(stepFrame);
      }
    };

    const resumeIfActive = () => {
      if (!disposed && !pageHidden && isIntersecting) {
        cancelScheduledFrame();
        lastTime = performance.now();
        stepFrame();
      }
    };

    const handleVisibility = () => {
      pageHidden = typeof document !== 'undefined' ? document.hidden : false;
      if (pageHidden) {
        cancelScheduledFrame();
      } else {
        resumeIfActive();
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);

    const handleMotionChange = (e: MediaQueryListEvent) => {
      prefersReducedMotion = e.matches;
    };
    motionQuery?.addEventListener('change', handleMotionChange);

    let intersectionObserver: IntersectionObserver | null = null;
    if (typeof IntersectionObserver === 'function') {
      intersectionObserver = new IntersectionObserver(
        (entries) => {
          const entry = entries[0];
          if (!entry) return;
          isIntersecting = entry.isIntersecting;
          if (!isIntersecting) {
            cancelScheduledFrame();
          } else {
            resumeIfActive();
          }
        },
        { threshold: 0.02 }
      );
      intersectionObserver.observe(container);
    }

    resumeIfActive();

    return () => {
      disposed = true;
      cancelScheduledFrame();
      document.removeEventListener('visibilitychange', handleVisibility);
      motionQuery?.removeEventListener('change', handleMotionChange);
      intersectionObserver?.disconnect();
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener('pointermove', handlePointerMove);
      renderer.domElement.removeEventListener('click', handleClick);
      controls.dispose();
      envTarget.dispose();
      pmremGenerator.dispose();
      for (const d of disposables) {
        d.dispose();
      }
      renderer.dispose();
      if (container.contains(renderer.domElement)) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [identities, visibleCorridors, selectedAgentId, webglStatus, onSelectAgent]);

  const hoveredAgent = identities.find((i) => i.agent_id === hoveredAgentId) ?? null;

  return (
    <div className="space-y-3">
      <div className="relative h-[300px] w-full rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
        {webglStatus.supported ? (
          <div ref={containerRef} className="w-full h-full" />
        ) : (
          <div className="w-full h-full flex flex-col items-center justify-center p-5 text-center space-y-2">
            <p className="text-xs font-mono-tech uppercase tracking-wider text-amber-300">
              2D Topology Fallback (WebGL Unavailable)
            </p>
            <div className="flex flex-wrap justify-center gap-2 max-w-xl">
              {identities.map((id) => (
                <button
                  key={id.agent_id}
                  type="button"
                  onClick={() => onSelectAgent?.(id.agent_id)}
                  className="px-3 py-1.5 rounded border border-slate-700 bg-slate-900 text-xs text-slate-200 hover:border-cyan-400/50"
                >
                  {id.agent_id} ({id.active_key_status})
                </button>
              ))}
            </div>
          </div>
        )}

        {hoveredAgent && (
          <div className="pointer-events-none absolute top-3 left-3 px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 text-xs text-slate-200">
            <p className="font-mono-tech text-cyan-300">
              {hoveredAgent.agent_id} · {hoveredAgent.agent_name}
            </p>
            <p className="text-[11px] text-slate-400 tabular-nums">
              Key: {hoveredAgent.active_key_id ?? 'NONE'} v
              {hoveredAgent.active_key_version ?? 0} ({hoveredAgent.active_key_status})
            </p>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono-tech uppercase text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex items-center gap-1.5 text-emerald-300">
            <span className="inline-block w-2.5 h-2.5 rounded-xs bg-emerald-400" />
            Verified Communication
          </span>
          <span className="flex items-center gap-1.5 text-amber-300">
            <span className="inline-block w-2.5 h-2.5 rounded-xs bg-amber-400" />
            Restricted Communication
          </span>
          <span className="flex items-center gap-1.5 text-rose-400">
            <span className="inline-block w-2.5 h-2.5 rounded-xs bg-rose-500" />
            Rejected / Blocked
          </span>
          <span className="flex items-center gap-1.5 text-violet-300">
            <span className="inline-block w-2.5 h-2.5 rounded-xs bg-violet-400" />
            Synthetic Simulation
          </span>
        </div>
        <span className="tabular-nums text-slate-500">
          {identities.length} Agent Nodes · {visibleCorridors.length} Active Corridors
        </span>
      </div>
    </div>
  );
});
