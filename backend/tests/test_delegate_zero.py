from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.models.credential import Credential


def test_admin_endpoints_reject_unauthenticated_access(client):
    res = client.post(
        "/api/v1/agents",
        json={"name": "Unauthorized Bot", "role": "Research"},
    )
    assert res.status_code == 401


def test_agent_credential_permission_lifecycle_and_revocation(client, admin_headers):
    # 1. Register agent
    reg = client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "id": "AGT-TEST-DZ1",
            "name": "Test Delegate Zero Agent",
            "agent_type": "Verification",
            "role": "Operations",
            "description": "Created during Phase 2 automated tests.",
        },
    )
    assert reg.status_code == 201
    agent_id = reg.json()["id"]

    # 2. Issue credential (raw secret shown once)
    cred_res = client.post(
        f"/api/v1/agents/{agent_id}/credentials",
        headers=admin_headers,
        json={"expires_in_days": 14},
    )
    assert cred_res.status_code == 201
    cred_id = cred_res.json()["credential"]["id"]
    raw_secret = cred_res.json()["raw_secret"]

    # Ensure raw_secret is NOT exposed in agent listing or credential metadata listing
    agents_list = client.get("/api/v1/agents").json()
    assert raw_secret not in str(agents_list)
    creds_list = client.get(f"/api/v1/agents/{agent_id}/credentials").json()
    assert raw_secret not in str(creds_list)

    # 3. Before permission assignment -> DENY
    deny_res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": agent_id,
            "resource": "INTERNAL_DOCUMENTS",
            "action": "read",
            "purpose": "Read before permission granted",
            "request_id": "REQ-DZ-001",
        },
    )
    assert deny_res.status_code == 200
    assert deny_res.json()["decision"] == "DENY"

    # 4. Assign permission -> ALLOW
    perm_res = client.post(
        f"/api/v1/agents/{agent_id}/permissions",
        headers=admin_headers,
        json={
            "permission_code": "internal.read",
            "resource_target": "INTERNAL_DOCUMENTS",
            "action": "read",
            "delegable": False,
        },
    )
    assert perm_res.status_code == 201
    perm_id = perm_res.json()["id"]

    allow_res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": agent_id,
            "resource": "INTERNAL_DOCUMENTS",
            "action": "read",
            "purpose": "Read with valid permission",
            "request_id": "REQ-DZ-002",
        },
    )
    assert allow_res.status_code == 200
    assert allow_res.json()["decision"] == "ALLOW"

    # 5. Revoke permission -> immediate DENY
    del_perm = client.delete(
        f"/api/v1/agents/{agent_id}/permissions/{perm_id}",
        headers=admin_headers,
    )
    assert del_perm.status_code == 200
    assert del_perm.json()["status"] == "REVOKED"

    after_perm_rev = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": agent_id,
            "resource": "INTERNAL_DOCUMENTS",
            "action": "read",
            "purpose": "Read after permission revoked",
            "request_id": "REQ-DZ-003",
        },
    )
    assert after_perm_rev.status_code == 200
    assert after_perm_rev.json()["decision"] == "DENY"

    # 6. Revoke credential -> authentication fails
    rev_cred = client.post(
        f"/api/v1/agents/{agent_id}/credentials/{cred_id}/revoke",
        headers=admin_headers,
        json={"reason": "Test credential revocation"},
    )
    assert rev_cred.status_code == 200
    assert rev_cred.json()["is_active"] is False

    after_cred_rev = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": agent_id,
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Use revoked credential",
            "request_id": "REQ-DZ-004",
        },
    )
    assert after_cred_rev.status_code == 200
    assert after_cred_rev.json()["decision"] == "DENY"
    assert "revoked" in after_cred_rev.json()["reason"].lower()


def test_credential_expiry_and_inactive_agent_rejected(client, admin_headers):
    reg = client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={"id": "AGT-TEST-EXP", "name": "Expiry Test Agent", "role": "Research"},
    )
    assert reg.status_code == 201

    cred_res = client.post(
        "/api/v1/agents/AGT-TEST-EXP/credentials",
        headers=admin_headers,
        json={"expires_in_days": 1},
    )
    cred_id = cred_res.json()["credential"]["id"]
    raw_secret = cred_res.json()["raw_secret"]

    # Force expiry in DB
    db = SessionLocal()
    try:
        c = db.query(Credential).filter(Credential.id == cred_id).first()
        c.expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
        db.commit()
    finally:
        db.close()

    exp_res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": "AGT-TEST-EXP",
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Expired credential test",
            "request_id": "REQ-EXP-001",
        },
    )
    assert exp_res.json()["decision"] == "DENY"
    assert "expired" in exp_res.json()["reason"].lower()

    # Rotate credential, then deactivate agent -> must still deny
    rot = client.post(
        "/api/v1/agents/AGT-TEST-EXP/credentials/rotate",
        headers=admin_headers,
        json={"expires_in_days": 5},
    )
    new_secret = rot.json()["raw_secret"]

    client.patch(
        "/api/v1/agents/AGT-TEST-EXP",
        headers=admin_headers,
        json={"status": "INACTIVE"},
    )

    inact_res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": new_secret},
        json={
            "agent_id": "AGT-TEST-EXP",
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Inactive agent test",
            "request_id": "REQ-EXP-002",
        },
    )
    assert inact_res.json()["decision"] == "DENY"
    assert "not active" in inact_res.json()["reason"].lower()


def test_bounded_delegation_cannot_exceed_parent_and_cascades_revocation(client, admin_headers):
    # Create parent and child agents
    client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={"id": "AGT-PAR-01", "name": "Parent Agent", "role": "Research"},
    )
    client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={"id": "AGT-CHD-01", "name": "Child Agent", "role": "Research"},
    )
    child_cred = client.post(
        "/api/v1/agents/AGT-CHD-01/credentials",
        headers=admin_headers,
        json={"expires_in_days": 7},
    ).json()["raw_secret"]

    # Grant delegable permission to parent
    p_perm = client.post(
        "/api/v1/agents/AGT-PAR-01/permissions",
        headers=admin_headers,
        json={
            "permission_code": "reports.read",
            "resource_target": "PUBLIC_REPORTS",
            "action": "read",
            "delegable": True,
        },
    ).json()

    # Attempting to delegate a permission parent does NOT own must fail (403)
    bad_dlg = client.post(
        "/api/v1/agents/AGT-PAR-01/delegate",
        headers=admin_headers,
        json={
            "child_agent_id": "AGT-CHD-01",
            "permission_ids": ["PRM-NONEXISTENT"],
            "scope": "invalid-escalation",
            "expires_in_hours": 12,
        },
    )
    assert bad_dlg.status_code == 403

    # Valid bounded delegation
    good_dlg = client.post(
        "/api/v1/agents/AGT-PAR-01/delegate",
        headers=admin_headers,
        json={
            "child_agent_id": "AGT-CHD-01",
            "permission_ids": [p_perm["id"]],
            "scope": "PUBLIC_REPORTS:read",
            "expires_in_hours": 12,
        },
    )
    assert good_dlg.status_code == 201

    # Child can read PUBLIC_REPORTS
    allow_child = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": child_cred},
        json={
            "agent_id": "AGT-CHD-01",
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Delegated read",
            "request_id": "REQ-DLG-001",
        },
    )
    assert allow_child.json()["decision"] == "ALLOW"

    # Revoke parent permission -> child access immediately denied
    client.delete(
        f"/api/v1/agents/AGT-PAR-01/permissions/{p_perm['id']}",
        headers=admin_headers,
    )
    deny_child = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": child_cred},
        json={
            "agent_id": "AGT-CHD-01",
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Delegated read after parent revocation",
            "request_id": "REQ-DLG-002",
        },
    )
    assert deny_child.json()["decision"] == "DENY"


def test_admin_session_token_auth_and_agent_soft_delete(client, admin_headers):
    # Invalid admin key rejected
    bad_login = client.post(
        "/api/v1/auth/admin/session",
        json={"admin_key": "wrong-admin-key-000"},
    )
    assert bad_login.status_code == 401

    # Valid admin key returns short-lived bearer token
    good_login = client.post(
        "/api/v1/auth/admin/session",
        json={"admin_key": admin_headers["X-Admin-Key"]},
    )
    assert good_login.status_code == 200
    token = good_login.json()["token"]
    bearer_headers = {"Authorization": f"Bearer {token}"}

    # Register + issue cred using bearer token
    reg = client.post(
        "/api/v1/agents",
        headers=bearer_headers,
        json={"id": "AGT-DEL-01", "name": "Soft Delete Test", "role": "Operations"},
    )
    assert reg.status_code == 201

    raw_secret = client.post(
        "/api/v1/agents/AGT-DEL-01/credentials",
        headers=bearer_headers,
        json={"expires_in_days": 7},
    ).json()["raw_secret"]

    # Soft delete agent
    deleted = client.delete("/api/v1/agents/AGT-DEL-01", headers=bearer_headers)
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "DEACTIVATED"
    assert deleted.json()["active_credentials_count"] == 0

    # Subsequent gateway evaluate must deny
    res = client.post(
        "/api/v1/gateway/evaluate",
        headers={"X-Agent-Credential": raw_secret},
        json={
            "agent_id": "AGT-DEL-01",
            "resource": "PUBLIC_REPORTS",
            "action": "read",
            "purpose": "Attempt after soft delete",
            "request_id": "REQ-DEL-001",
        },
    )
    assert res.status_code == 200
    assert res.json()["decision"] == "DENY"

