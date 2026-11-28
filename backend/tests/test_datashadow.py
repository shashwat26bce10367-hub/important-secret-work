from app.seed import DEMO_SANDBOX_SECRETS


def test_resource_classification_and_confidential_restrictions(client, admin_headers):
    # Create PUBLIC, INTERNAL, CONFIDENTIAL test resources
    for code, cls in [
        ("TEST_PUBLIC_RES", "PUBLIC"),
        ("TEST_INTERNAL_RES", "INTERNAL"),
        ("TEST_CONF_RES", "CONFIDENTIAL"),
    ]:
        r = client.post(
            "/api/v1/resources",
            headers=admin_headers,
            json={
                "code": code,
                "name": f"Test {cls} Resource",
                "classification": cls,
            },
        )
        assert r.status_code == 201
        assert r.json()["classification"] == cls

    # Reclassify resource via datashadow/classify
    recls = client.post(
        "/api/v1/datashadow/classify",
        headers=admin_headers,
        json={"resource_code": "TEST_INTERNAL_RES", "classification": "CONFIDENTIAL"},
    )
    assert recls.status_code == 200
    assert recls.json()["classification"] == "CONFIDENTIAL"

    # Grant Research agent explicit permission on TEST_CONF_RES, WITHOUT an ALLOW policy
    client.post(
        "/api/v1/agents/AGT-RES-001/permissions",
        headers=admin_headers,
        json={
            "permission_code": "test.conf.read",
            "resource_target": "TEST_CONF_RES",
            "action": "read",
        },
    )
    res_cred = DEMO_SANDBOX_SECRETS["AGT-RES-001"]
    deny_no_policy = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": res_cred},
        json={
            "agent_id": "AGT-RES-001",
            "resource": "TEST_CONF_RES",
            "action": "read",
            "purpose": "Confidential read without explicit policy",
            "request_id": "REQ-DS-CONF-001",
        },
    )
    assert deny_no_policy.json()["decision"] == "DENY"


def test_export_control_approved_vs_unapproved_destination(client):
    fin_cred = DEMO_SANDBOX_SECRETS["AGT-FIN-001"]

    # Unapproved destination -> DENY
    unapproved = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": fin_cred},
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "export",
            "purpose": "Export to unapproved external host",
            "destination": "evil-dropzone.external",
            "request_id": "REQ-EXP-BAD-01",
        },
    )
    assert unapproved.status_code == 200
    assert unapproved.json()["decision"] == "DENY"

    # Approved destination -> ALLOW
    approved = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": fin_cred},
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "export",
            "purpose": "Export to approved compliance bucket",
            "destination": "sec-compliance-bucket",
            "request_id": "REQ-EXP-OK-01",
        },
    )
    assert approved.status_code == 200
    assert approved.json()["decision"] == "ALLOW"

    # Verify events recorded in DataShadow
    events = client.get("/api/v1/datashadow/events").json()
    req_ids = [e["request_id"] for e in events]
    assert "REQ-EXP-BAD-01" in req_ids
    assert "REQ-EXP-OK-01" in req_ids


def test_datashadow_evaluate_export_check_and_resources_distribution(client):
    summary = client.get("/api/v1/datashadow/resources")
    assert summary.status_code == 200
    body = summary.json()
    assert body["distribution"]["PUBLIC"] >= 1
    assert body["distribution"]["INTERNAL"] >= 1
    assert body["distribution"]["CONFIDENTIAL"] >= 2
    assert "sec-compliance-bucket" in body["approved_destinations"]

    # Direct DataShadow evaluate check
    eval_allow = client.post(
        "/api/v1/datashadow/evaluate",
        json={
            "agent_id": "AGT-HR-001",
            "resource": "EMPLOYEE_DB",
            "action": "read",
        },
    )
    assert eval_allow.status_code == 200
    assert eval_allow.json()["allowed"] is True
    assert eval_allow.json()["classification"] == "CONFIDENTIAL"

    eval_deny = client.post(
        "/api/v1/datashadow/evaluate",
        json={
            "agent_id": "AGT-SUP-001",
            "resource": "EMPLOYEE_DB",
            "action": "read",
        },
    )
    assert eval_deny.status_code == 200
    assert eval_deny.json()["allowed"] is False

    # Export check endpoint
    exp_bad = client.post(
        "/api/v1/datashadow/export-check",
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "destination": "unknown-external-host",
        },
    )
    assert exp_bad.status_code == 200
    assert exp_bad.json()["allowed"] is False
    assert exp_bad.json()["destination_approved"] is False

    exp_good = client.post(
        "/api/v1/datashadow/export-check",
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "destination": "sec-compliance-bucket",
        },
    )
    assert exp_good.status_code == 200
    assert exp_good.json()["allowed"] is True
    assert exp_good.json()["destination_approved"] is True

