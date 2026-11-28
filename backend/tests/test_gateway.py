from app.seed import DEMO_SANDBOX_SECRETS


def test_malformed_gateway_request_rejected(client):
    res = client.post(
        "/api/v1/gateway/evaluate",
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "truncate_all",  # invalid action
            "purpose": "Invalid action test",
            "request_id": "REQ-BAD-001",
        },
    )
    assert res.status_code == 422


def test_unknown_agent_denied_and_audited(client):
    res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": "tf_invalid_secret_token_999"},
        json={
            "agent_id": "AGT-UNKNOWN-999",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Unknown actor probe",
            "request_id": "REQ-UNK-001",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "DENY"
    assert body["audit_recorded"] is True
    assert body["module_statuses"]["PHANTOMNET"] == "NOT_IMPLEMENTED"


def test_duplicate_request_id_rejected(client):
    cred = DEMO_SANDBOX_SECRETS["AGT-FIN-001"]
    payload = {
        "agent_id": "AGT-FIN-001",
        "resource": "FINANCIAL_DB",
        "action": "read",
        "purpose": "First treasury read",
        "request_id": "REQ-DUP-100",
    }
    first = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": cred},
        json=payload,
    )
    assert first.status_code == 200
    assert first.json()["decision"] == "ALLOW"

    second = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": cred},
        json=payload,
    )
    assert second.status_code == 409


def test_impersonation_blocked_by_credential_binding(client):
    fin_cred = DEMO_SANDBOX_SECRETS["AGT-FIN-001"]
    res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": fin_cred},
        json={
            "agent_id": "AGT-HR-001",  # Attempting to impersonate HR Agent
            "resource": "EMPLOYEE_DB",
            "action": "read",
            "purpose": "Impersonation test",
            "request_id": "REQ-SPOOF-001",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "DENY"
    assert "impersonate" in body["reason"].lower()
