from app.schemas.gateway import RiskLevelType


class DecisionEngine:
    @staticmethod
    def compute_risk_level(
        *,
        decision: str,
        resource_classification: str,
        action: str,
        identity_ok: bool,
        risk_signal: str | None,
    ) -> RiskLevelType:
        if decision == "ALLOW":
            if resource_classification.upper() == "CONFIDENTIAL" or action == "export":
                return "MEDIUM"
            return "LOW"

        if not identity_ok:
            return "CRITICAL"
        if risk_signal and ("Unapproved export" in risk_signal or "Deception" in risk_signal):
            return "CRITICAL"
        if resource_classification.upper() == "CONFIDENTIAL" or action in ("delete", "export"):
            return "HIGH"
        return "MEDIUM"
