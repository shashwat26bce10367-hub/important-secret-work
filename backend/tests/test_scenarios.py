from app.seed import DEMO_SANDBOX_SECRETS


def test_five_demonstration_scenarios(client, admin_headers):
    # SCENARIO 1: Finance Agent requests FINANCIAL_DB with financial.read -> ALLOW
    s1 = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": DEMO_SANDBOX_SECRETS["AGT-FIN-001"]},
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Scenario 1: Authorized financial report read",
            "request_id": "REQ-SCEN-001",
        },
    )
    assert s1.status_code == 200
    assert s1.json()["decision"] == "ALLOW"
    assert s1.json()["audit_recorded"] is True

    # SCENARIO 2: Research Agent requests FINANCIAL_DB without financial.read -> DENY
    s2 = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": DEMO_SANDBOX_SECRETS["AGT-RES-001"]},
        json={
            "agent_id": "AGT-RES-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Scenario 2: Unauthorized financial database probe",
            "request_id": "REQ-SCEN-002",
        },
    )
    assert s2.status_code == 200
    assert s2.json()["decision"] == "DENY"
    assert s2.json()["audit_recorded"] is True

    # SCENARIO 3: Finance Agent exports confidential data to unapproved destination -> DENY
    s3 = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": DEMO_SANDBOX_SECRETS["AGT-FIN-001"]},
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "export",
            "purpose": "Scenario 3: Export confidential financial data",
            "destination": "unapproved-public-webhook",
            "request_id": "REQ-SCEN-003",
        },
    )
    assert s3.status_code == 200
    assert s3.json()["decision"] == "DENY"
    assert s3.json()["audit_recorded"] is True

    # SCENARIO 4: HR Agent accesses EMPLOYEE_DB with employee.read + policy -> ALLOW
    s4 = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": DEMO_SANDBOX_SECRETS["AGT-HR-001"]},
        json={
            "agent_id": "AGT-HR-001",
            "resource": "EMPLOYEE_DB",
            "action": "read",
            "purpose": "Scenario 4: Authorized HR personnel lookup",
            "request_id": "REQ-SCEN-004",
        },
    )
    assert s4.status_code == 200
    assert s4.json()["decision"] == "ALLOW"
    assert s4.json()["audit_recorded"] is True

    # SCENARIO 5: Admin revokes Operations Agent credentials; agent attempts request -> DENY
    ops_secret = DEMO_SANDBOX_SECRETS["AGT-OPS-001"]
    creds = client.get("/api/v1/agents/AGT-OPS-001/credentials").json()
    for c in creds:
        if c["is_active"]:
            client.post(
                f"/api/v1/agents/AGT-OPS-001/credentials/{c['id']}/revoke",
                headers=admin_headers,
                json={"reason": "Scenario 5 credential revocation"},
            )

    s5 = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": ops_secret},
        json={
            "agent_id": "AGT-OPS-001",
            "resource": "INTERNAL_DOCUMENTS",
            "action": "read",
            "purpose": "Scenario 5: Post-revocation request",
            "request_id": "REQ-SCEN-005",
        },
    )
    assert s5.status_code == 200
    assert s5.json()["decision"] == "DENY"
    assert s5.json()["audit_recorded"] is True

    # Verify all 5 scenarios generated database-backed audit records
    audit_rows = client.get("/api/v1/audit/records?limit=50").json()
    recorded_reqs = {r["request_id"] for r in audit_rows}
    for req_id in [
        "REQ-SCEN-001",
        "REQ-SCEN-002",
        "REQ-SCEN-003",
        "REQ-SCEN-004",
        "REQ-SCEN-005",
    ]:
        assert req_id in recorded_reqs
