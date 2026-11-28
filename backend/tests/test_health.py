def test_health_endpoint(client):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["application_name"] == "TRUSTFABRIC Security Platform"
    assert body["status"] == "HEALTHY"
    assert body["database_status"] == "CONNECTED"
    assert body["api_version"] == "1.0.0"
