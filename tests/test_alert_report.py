import asyncio
import json
import time

from sagedral_ml.database.connection import init_db
from sagedral_ml.scripts import alert_report
import sagedral_ml.database.connection as db_connection
from sagedral_ml.database.models import AlertModel


def test_alert_report_breakdown():
    async def seed():
        await init_db()
        async with db_connection.AsyncSessionLocal() as db:
            for i in range(3):
                db.add(AlertModel(alert_id=f"rep-{time.time()}-{i}", timestamp=time.time() - i, src_ip="10.10.10.77",
                                  dst_ip="10.10.10.1", dst_port=8000, protocol="TCP", attack_type="DDoS",
                                  severity="HIGH", final_score=0.8, action_taken="ALERTED",
                                  signature_matched=json.dumps(["BEH-004"]), ml_anomaly_score=0.91,
                                  ml_attack_class="DDoS", ml_model_version="1.0.x", behavioral=1,
                                  feature_vector_json=json.dumps({"flow_packets_per_sec": 120.0, "dst_port": 8000})))
            await db.commit()
    asyncio.run(seed())
    rows, totals = asyncio.run(alert_report.fetch("10.10.10.77", time.time() - 3600))
    text = alert_report.render("10.10.10.77", 1, rows, totals)
    assert len(rows) == 3
    assert "| BEH-004 | 3 |" in text and "| behaviour+ML | 3 |" in text
    assert "10.10.10.1:8000/TCP" in text and "flow_packets_per_sec" in text
