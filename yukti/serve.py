"""Start Yukti's real app for the reference stack: no simulator, strict binding.

Wiring only, no product logic. Ingest and operator tokens come from the environment
(YUKTI_INGEST_TOKENS, YUKTI_OPERATOR_TOKENS); the durable chain file path from
YUKTI_EVIDENCE_PATH. A trace with no registered envelope is GATEd, never allowed.
"""
import uvicorn

from yukti.core.policy.base import Decision
from yukti.serve.api import create_app

app = create_app(run_simulator=False, unbound_agent_decision=Decision.GATE)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
