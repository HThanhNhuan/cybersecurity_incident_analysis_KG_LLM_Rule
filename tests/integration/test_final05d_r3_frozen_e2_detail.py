"""Integration tests for FINAL-05D-R3 read-only frozen E2 case detail endpoint."""
from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.api.dependencies import get_db
from backend.api.main import create_app
from backend.persistence.database import Base


def test_frozen_e2_detail_endpoint_read_only_and_case_specific() -> None:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        # 1. Compiled case with determinate SIED results & graph evidence
        resp_pub05 = client.get("/api/v1/cases/e2-research/pub_05_splunk_schtasks/detail")
        assert resp_pub05.status_code == 200
        d5 = resp_pub05.json()
        assert d5["case_id"] == "pub_05_splunk_schtasks"
        assert d5["compiled"] is True
        assert d5["manifest_verified"] is True
        assert d5["sied_tp_fp_tn_fn"] == "1/0/2/0"
        assert len(d5["graph_evidence"]) == 2
        assert d5["sigma_yaml"]
        assert d5["artifact_hashes"]["request_sha256"]
        assert d5["artifact_hashes"]["response_sha256"]
        assert len(d5["artifacts"]) >= 5

        # 1b. BITSAdmin case with 1/3 determinate TN and verified digests + reconciled candidate selection
        resp_pub01 = client.get("/api/v1/cases/e2-research/pub_01_otrf_bitsadmin_download/detail")
        assert resp_pub01.status_code == 200
        d1 = resp_pub01.json()
        assert d1["artifact_hashes"]["request_sha256"] == "a5d6ea8f096fca94b489aaa66f6a077d33693d346e041867a475c93359bfe52c"
        assert d1["artifact_hashes"]["response_sha256"] == "c8f5dde63a08801e48265108d6813514fb8c19f1167c2b64e3515c2893fc5a29"
        assert "canon_8d044049d917" in d1["model_selected_canonical_ids"]
        assert "canon_8d044049d917" in d1["compiled_canonical_ids"]
        art_by_id = {a["artifact_id"]: a for a in d1["artifacts"]}
        assert art_by_id["selection_response"]["integrity_status"] == "RESPONSE_CONTENT_VERIFIED"
        assert art_by_id["closure_checkpoint"]["integrity_status"] == "IDENTITY_VERIFIED"

        # 1c. Verify all 16 E2 M3 cases resolve cleanly read-only
        list_resp = client.get("/api/v1/cases/e2-research")
        assert list_resp.status_code == 200
        all_cases = list_resp.json()
        assert len(all_cases) == 16
        for item in all_cases:
            det = client.get(f"/api/v1/cases/e2-research/{item['case_id']}/detail")
            assert det.status_code == 200
            assert det.json()["manifest_verified"] is True

        # 2. Compiled case with NON_DETERMINATE_ONLY SIED
        resp_pub03 = client.get("/api/v1/cases/e2-research/pub_03_otrf_esentutl_sam_copy/detail")
        assert resp_pub03.status_code == 200
        d3 = resp_pub03.json()
        assert d3["sied_tp_fp_tn_fn"] == "NON_DETERMINATE_ONLY"

        # 3. Positive preflight abstention
        resp_pub04 = client.get("/api/v1/cases/e2-research/pub_04_otrf_psh_httplistener/detail")
        assert resp_pub04.status_code == 200
        d4 = resp_pub04.json()
        assert d4["abstained"] is True
        assert d4["compiled"] is False
        assert d4["sigma_yaml"] is None

        # 4. Negative control abstention
        resp_syn08 = client.get("/api/v1/cases/e2-research/syn_08_insufficient_evidence_ctrl/detail")
        assert resp_syn08.status_code == 200
        d8 = resp_syn08.json()
        assert d8["case_role"] == "CONTROL_CASE"
        assert d8["abstained"] is True

        # 5. Unknown case -> 404
        resp_404 = client.get("/api/v1/cases/e2-research/nonexistent_case_xyz/detail")
        assert resp_404.status_code == 404
