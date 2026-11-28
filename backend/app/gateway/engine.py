import logging
import time
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.authorization.service import AuthorizationService
from app.datashadow.service import DataShadowService
from app.gateway.decision_engine import DecisionEngine
from app.gateway.request_validator import RequestValidator
from app.identity.service import IdentityService
from app.schemas.gateway import (
    GatewayEvaluateRequest,
    GatewayEvaluateResponse,
    GatewayStepResult,
)

logger = logging.getLogger("trustfabric.gateway")


class SecurityGatewayEngine:
    @classmethod
    def evaluate(
        cls,
        db: Session,
        payload: GatewayEvaluateRequest,
        presented_credential: Optional[str],
    ) -> GatewayEvaluateResponse:
        """
        Fail-closed 11-step Zero-Trust Security Gateway evaluation pipeline.
        Any exception in identity, permission, or policy evaluation results in DENY.
        """
        steps: List[GatewayStepResult] = []
        modules_checked: List[str] = []
        module_statuses = {
            "DELEGATE_ZERO": "NOT_EXECUTED",
            "DATASHADOW": "NOT_EXECUTED",
            "PHANTOMNET": "NOT_IMPLEMENTED",
            "PROOFLOOP": "BASIC_AUDIT_ONLY",
        }

        # Step 1 & 2: Request received & duplicate request_id check
        t0 = time.perf_counter()
        RequestValidator.ensure_unique_request_id(db, payload)
        steps.append(
            GatewayStepResult(
                phase="request",
                label="Request Validated",
                detail=f"Validated request {payload.request_id} for {payload.action} on {payload.resource}.",
                passed=True,
                duration_ms=max(1, int((time.perf_counter() - t0) * 1000)),
            )
        )

        decision = "DENY"
        reason = "Fail-closed default denial."
        risk_level = "HIGH"
        policy_triggered: Optional[str] = None
        audit_record_id: Optional[str] = None
        audit_sha256: Optional[str] = None
        authenticated_agent_id: Optional[str] = None
        agent_name = payload.agent_id
        resource_classification = "UNKNOWN"
        resource_name = payload.resource
        identity_ok = False
        risk_signal: Optional[str] = None

        try:
            # Step 3 & 4: Identify & authenticate agent via credential
            t1 = time.perf_counter()
            identity_ok, agent, id_reason = IdentityService.authenticate_request(
                db, payload.agent_id, presented_credential
            )
            modules_checked.append("DELEGATE_ZERO")
            if agent is not None:
                authenticated_agent_id = agent.id
                agent_name = agent.name

            steps.append(
                GatewayStepResult(
                    phase="identity",
                    label="DELEGATE ZERO Identity & Credential Check",
                    detail=id_reason,
                    passed=identity_ok,
                    duration_ms=max(1, int((time.perf_counter() - t1) * 1000)),
                )
            )

            if not identity_ok or agent is None:
                module_statuses["DELEGATE_ZERO"] = "FAILED"
                reason = id_reason
                risk_signal = "Authentication or agent status failure"
            else:
                # Step 5: Verify target resource exists
                resource = DataShadowService.get_resource_by_code_or_id(db, payload.resource)
                if not resource or not resource.is_active:
                    module_statuses["DELEGATE_ZERO"] = "VERIFIED"
                    module_statuses["DATASHADOW"] = "FAILED"
                    reason = f"Protected resource '{payload.resource}' does not exist or is inactive."
                    risk_signal = "Unknown resource probe"
                    steps.append(
                        GatewayStepResult(
                            phase="policy",
                            label="Resource Resolution",
                            detail=reason,
                            passed=False,
                            duration_ms=1,
                        )
                    )
                else:
                    resource_classification = resource.classification.upper()
                    resource_name = resource.name

                    # Step 6: Evaluate database-backed RBAC & delegated permissions
                    t2 = time.perf_counter()
                    perm_ok, _, perm_reason = AuthorizationService.check_permission(
                        db, agent, resource, payload.action
                    )
                    module_statuses["DELEGATE_ZERO"] = "VERIFIED" if perm_ok else "DENIED"

                    steps.append(
                        GatewayStepResult(
                            phase="authorization",
                            label="DELEGATE ZERO Permission Check",
                            detail=perm_reason,
                            passed=perm_ok,
                            duration_ms=max(1, int((time.perf_counter() - t2) * 1000)),
                        )
                    )

                    # Step 7 & 8: Evaluate DataShadow classification, policies & risk signals
                    t3 = time.perf_counter()
                    ds_ok, pol_id, ds_reason, ds_signal = DataShadowService.evaluate_data_policy(
                        db,
                        agent=agent,
                        resource=resource,
                        action=payload.action,
                        destination=payload.destination,
                        permission_granted=perm_ok,
                    )
                    modules_checked.append("DATASHADOW")
                    module_statuses["DATASHADOW"] = "VERIFIED" if ds_ok else "DENIED"
                    policy_triggered = pol_id
                    risk_signal = ds_signal

                    steps.append(
                        GatewayStepResult(
                            phase="policy",
                            label=f"DATASHADOW ({resource_classification}) Policy Gate",
                            detail=ds_reason,
                            passed=ds_ok,
                            duration_ms=max(1, int((time.perf_counter() - t3) * 1000)),
                        )
                    )

                    if perm_ok and ds_ok:
                        decision = "ALLOW"
                        reason = f"Authorized: {perm_reason} {ds_reason}"
                    elif not perm_ok:
                        decision = "DENY"
                        reason = perm_reason
                    else:
                        decision = "DENY"
                        reason = ds_reason

                    # Record DataShadow movement/access event
                    DataShadowService.record_data_event(
                        db,
                        request_id=payload.request_id,
                        agent_id=agent.id,
                        agent_name=agent.name,
                        source_resource=resource.code,
                        destination=payload.destination,
                        action=payload.action,
                        classification=resource_classification,
                        policy_result=pol_id or "DENIED",
                        decision=decision,
                        risk_signal=risk_signal,
                    )

        except Exception as exc:
            # Fail-closed enforcement: never allow access if an internal security module errors
            logger.exception("Security gateway evaluation failed closed for request=%s: %s", payload.request_id, exc)
            decision = "DENY"
            reason = "Gateway fail-closed: security evaluation encountered an internal error."
            risk_signal = "Gateway internal evaluation failure"

        risk_level = DecisionEngine.compute_risk_level(
            decision=decision,
            resource_classification=resource_classification,
            action=payload.action,
            identity_ok=identity_ok,
            risk_signal=risk_signal,
        )

        steps.append(
            GatewayStepResult(
                phase="decision",
                label=f"Gateway Verdict: {decision}",
                detail=reason,
                passed=(decision == "ALLOW"),
                duration_ms=1,
            )
        )

        # Step 10: Persist AccessRequest + SHA-256 AuditRecord
        AuditService.record_access_request(
            db,
            request_id=payload.request_id,
            claimed_agent_id=payload.agent_id,
            authenticated_agent_id=authenticated_agent_id,
            resource_code=payload.resource.upper(),
            action=payload.action,
            purpose=payload.purpose,
            destination=payload.destination,
            decision=decision,
            reason=reason,
            risk_level=risk_level,
        )

        audit_rec = AuditService.record_audit_event(
            db,
            request_id=payload.request_id,
            event_type=f"Gateway {decision}: {payload.action} -> {payload.resource}",
            agent_id=authenticated_agent_id or payload.agent_id,
            agent_name=agent_name,
            resource_name=resource_name,
            decision=decision,
            severity="INFO" if decision == "ALLOW" else ("CRITICAL" if risk_level == "CRITICAL" else "WARNING"),
            policy_id=policy_triggered or "GATEWAY-CORE",
            summary=reason,
            payload={
                "request_id": payload.request_id,
                "claimed_agent_id": payload.agent_id,
                "authenticated_agent_id": authenticated_agent_id,
                "resource": payload.resource,
                "classification": resource_classification,
                "action": payload.action,
                "destination": payload.destination,
                "purpose": payload.purpose,
                "risk_level": risk_level,
                "risk_signal": risk_signal,
                "modules_checked": modules_checked,
            },
        )
        db.commit()
        audit_record_id = audit_rec.id
        audit_sha256 = audit_rec.sha256_hash

        steps.append(
            GatewayStepResult(
                phase="evidence",
                label="Audit Record Sealed",
                detail=f"Recorded {audit_record_id} (SHA-256 {audit_sha256[:16]}...).",
                passed=True,
                duration_ms=1,
            )
        )

        logger.info(
            "Gateway decision=%s request_id=%s agent=%s resource=%s action=%s risk=%s",
            decision,
            payload.request_id,
            payload.agent_id,
            payload.resource,
            payload.action,
            risk_level,
        )

        return GatewayEvaluateResponse(
            request_id=payload.request_id,
            agent_id=payload.agent_id,
            resource=payload.resource,
            action=payload.action,
            decision=decision,
            reason=reason,
            risk_level=risk_level,
            modules_checked=modules_checked,
            module_statuses=module_statuses,
            policy_triggered=policy_triggered,
            audit_recorded=True,
            audit_record_id=audit_record_id,
            audit_sha256=audit_sha256,
            steps=steps,
            timestamp=datetime.now(timezone.utc),
        )
