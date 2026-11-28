import os
import tempfile
from typing import Generator

import pytest
from fastapi.testclient import TestClient

# Configure isolated test environment BEFORE importing app modules
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()

os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.name}"
os.environ["TRUSTFABRIC_ENV"] = "test"
os.environ["TRUSTFABRIC_ADMIN_KEY"] = "test_admin_secret_key_2026"
os.environ["TRUSTFABRIC_SESSION_SECRET"] = "test_session_secret_2026"
os.environ["TRUSTFABRIC_SEED_DEMO_DATA"] = "true"

from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session")
def client() -> Generator[TestClient, None, None]:
    app = create_app()
    with TestClient(app) as c:
        yield c
    if os.path.exists(_tmp_db.name):
        os.unlink(_tmp_db.name)


@pytest.fixture(scope="session")
def admin_headers() -> dict[str, str]:
    return {"X-Admin-Key": "test_admin_secret_key_2026"}
