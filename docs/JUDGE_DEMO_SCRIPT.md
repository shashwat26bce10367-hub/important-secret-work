# TRUSTFABRIC NEXUS — TIMED JUDGE DEMONSTRATION SCRIPT
## 8 to 10 Minute Technical Walkthrough & Live Execution Script

**Target Audience:** Technical Judges, Security Architects, Hackathon Evaluators  
**Total Allocated Time:** 8–10 Minutes (6 min presentation + 3 min Q&A buffer)  
**Primary Visual Experience:** Judge Command Center / 3D Spatial Universe  
**Operating Persona:** Lead Security Engineer / Platform Architect  

---

## Pre-Demo Checklist (T-Minus 2 Minutes)
1. Ensure dev server is healthy (`curl -s http://localhost:3000/api/v1/health` returns status `HEALTHY`).
2. Verify Admin Key is configured (runtime environment: `lionheart1590` or configured token).
3. Open application in browser at root URL (`/`).
4. Ensure 3D WebGL scene has pre-warmed shaders and zero canvas errors.

---

## Minute 00:00 – 01:30 | Problem Setup & Architectural Vision
### Screen: Command Center (`NexusCoreScene.tsx`)

**Action:**
- Show the central 3D universe with rotating gyroscopic trust boundary rings, agent nodes, and resource planets.
- Click **"Nexus Universe"** tab in navigation.

**Spoken Script:**
> *"Judges, autonomous AI agents are rapidly moving from chat windows to executing enterprise workflows. In modern multi-agent systems, agents delegate tasks to other agents, call database APIs, and stage data for export. But this creates a massive security blindspot: traditional network firewalls and API gateways cannot distinguish between a legitimate tool invocation and a compromised agent executing rogue instructions.*
>
> *TRUSTFABRIC NEXUS is the first zero-trust security gateway and cryptographic evidence ledger purpose-built for autonomous AI agent networks. Every agent action must pass through our fail-closed security gateway, which combines identity verification, data classification, deception tripwires, and independent state verification sealed into an immutable SHA-256 cryptographic ledger.*
>
> *Let's see this in action."*

---

## Minute 01:30 – 03:30 | The Signature Demo & Judge View
### Screen: Attack Sim → Signature Demo Tab (`SignatureDemoView.tsx`)

**Action:**
- Navigate to the **"Attack Sim"** module, select the **"Signature Demo"** mode.
- Point out the left-hand panel: 3 Scenarios, Playback Speed controls, Response Mode selector (`POLICY_AUTHORIZED_AUTOMATION`), and Auto-approve synthetic toggle.
- Click the **"Judge View"** button in the top-right corner to toggle **Presentation Mode**.

**Spoken Script:**
> *"We built a dedicated Judge Command Center. Notice that in Presentation Mode, developer clutter is stripped away, focusing entirely on the 8-stage lifecycle: ATTACK, DETECT, ANALYZE, DECIDE, RESPOND, VERIFY, RECORD, and REPORT.*
>
> *Crucially: all tests run against isolated synthetic actors prefixed with `SIM-AGT-DEMO-*`. Our real operational agents and ledgers are strictly immutable. We never fabricate results—every stage you will observe triggers real backend code in our Express server."*

---

## Minute 03:30 – 05:30 | Executing Scenario C: The Coordinated Multi-Agent Attack
### Screen: Judge Presentation Mode Overlay

**Action:**
- Select **Scenario C · Coordinated Multi-Agent Attack & Deception Trap**.
- Point out the 3 synthetic agents involved: `SIM-AGT-DEMO-RES` (compromised researcher), `SIM-AGT-DEMO-SUP` (delegated accomplice), and `SIM-AGT-DEMO-FIN` (impersonated finance analyst).
- Click **"Run Lifecycle"** (or use **"Step-by-Step"** if the judge asks for granular stepping).

**What the Judges See in 3D:**
1. **ATTACK:** An orange adversarial beam shoots from `SIM-AGT-DEMO-RES` toward `FINANCIAL_DB`.
2. **DETECT:** The beam is blocked with a crimson shockwave ring at the Trust Boundary. DELEGATE ZERO detects unauthorized delegation; DATASHADOW detects confidential export attempt; and PHANTOMNET detects interaction with `FINANCE_DECOY_LEDGER`.
3. **ANALYZE:** Unified Intelligence correlates the cross-module breach, calculating a contextual risk score of 98/100.
4. **DECIDE:** Deterministic response policy triggers `CONTAIN_AND_ISOLATE_AGENT`.
5. **RESPOND:** The orchestrator suspends the rogue synthetic agent and revokes its credentials.
6. **VERIFY (PROOFLOOP):** An emerald verification ring forms around the agent as PROOFLOOP queries the memory model directly to confirm suspension.
7. **RECORD (ORACLE ZERO):** Evidence is indexed with a SHA-256 digest into the immutable hash ledger.
8. **REPORT:** The final verdict banner changes to **`ATTACK_CONTAINED_AND_VERIFIED`**.

**Spoken Script:**
> *"Watch the 3D scene: our primary attacker agent attempts a chained delegation to escalate privileges and exfiltrate data from our financial database. Notice that our DATASHADOW module detects the confidential classification and blocks the egress route.*
>
> *Simultaneously, the attacker probes our deception grid and touches our decoy ledger, `FINANCE_DECOY_LEDGER`. This immediately fires a PHANTOMNET incident. Our Unified Intelligence engine correlates both signals into a confirmed multi-agent campaign.*
>
> *Now, pay close attention to Stage 6: VERIFY. Most systems return HTTP 200 and assume the agent was stopped. Our PROOFLOOP verifier does not trust return codes. It queries the runtime memory state directly to verify that the agent's status is SUSPENDED and that its active credential count is zero. Only when direct state verification succeeds does the cage turn emerald and ORACLE ZERO cryptographically seal the record into the ledger."*

---

## Minute 05:30 – 07:00 | Deep Dive into Verification & Exportable Reports
### Screen: Standard Signature Demo View → Tabs: "ProofLoop & Ledger" and "HTML Report"

**Action:**
- Click **"Exit Presentation"** to return to the dual-column command view.
- Click on the **"ProofLoop & Ledger"** tab to show the cryptographic evidence IDs and SHA-256 digests.
- Click **"HTML Report"** (or **"Preview"**).
- Show the standalone report modal with the complete causal chain and synthetic provenance badge.

**Spoken Script:**
> *"Let's look under the hood at the evidence. In the ProofLoop & Ledger tab, you can see every event is tied to an immutable SHA-256 hash. If any past transaction were modified in memory, our continuous integrity checker would flag the exact compromised index.*
>
> *We can also generate an independent, standalone HTML investigation report with one click. This document includes the full causal graph—from the initial honeypot tripwire to the containment action and cryptographic verification hash—ready for compliance auditors and forensic teams."*

---

## Minute 07:00 – 08:30 | Technical Defensibility & Disclosures
### Screen: Reliability & Scorecard / Analytics View (`AnalyticsView.tsx`)

**Action:**
- Navigate to the **"Analytics"** view and show the **Reliability & Resilience Scorecard**.
- Highlight the **Critical Security Veto Rule** and benchmark latencies ($P99 < 12\text{ms}$).

**Spoken Script:**
> *"We want to be completely transparent with the judging panel about what is implemented versus our deployment scope:
>
> 1. **Deterministic Security:** While we integrate Gemini for human-readable summaries and advisory, AI advisory carries an explicit `AI_ADVISORY_NON_BINDING` label. All blocking and containment decisions are strictly deterministic.
> 2. **Performance:** In Stage 5E, we benchmarked 10 core operations under 100 concurrent requests with zero race conditions.
> 3. **Critical Security Veto Rule:** Our reliability scorecard has a strict veto rule: if a single security invariant fails under stress, the scorecard zeroes the reliability grade regardless of speed.
> 4. **Scope:** This is a fully working full-stack prototype running in memory (`PROCESS_LOCAL_RAM`), with zero external paid infrastructure. All 51 unit and integration tests are passing."*

---

## Minute 08:30 – 10:00 | Judge Q&A & Wrap-Up

**Concluding Statement:**
> *"TRUSTFABRIC NEXUS gives enterprises the confidence to deploy autonomous multi-agent systems by ensuring that autonomy is always bounded by verifiable, mathematical zero-trust security. Thank you, and we welcome your questions."*

---

## Contingency & Fallback Guide
- **If the judge asks for Step-by-Step execution:**
  - Click **"Step-by-Step"** instead of "Run Lifecycle". Then click **"Advance Next Stage"** for each phase so the judge can inspect the timeline event at every step.
- **If the judge asks about human-in-the-loop approval:**
  - Switch Response Mode to `APPROVAL_REQUIRED`, uncheck `Auto-approve synthetic containment`, and run the demo. At Stage 9 (RESPONSE_DECISION), the system pauses in `PENDING_APPROVAL` status until you click **"Approve & Execute Synthetic Containment Now"**.
- **If the browser WebGL context is lost:**
  - The scene automatically detects WebGL support via `detectWebGLSupport()`. If lost, click the refresh button on the 3D canvas or inspect via the data tables—the entire application functions identically without 3D acceleration.
