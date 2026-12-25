"""Yukti's real app for the lab, with the lab's many agents read from a file (a list of
thousands does not fit in one environment variable)."""
import json
import os

import uvicorn

from yukti.core.policy.base import Decision
from yukti.serve.api import create_app

agents = json.load(open("/lab/.run/agents.json"))
app = create_app(
    run_simulator=False, unbound_agent_decision=Decision.GATE,
    ingest_principals={os.environ["LAB_GATEWAY_TOKEN"]: "lab-gateway",
                       os.environ["LAB_DIRECT_TOKEN"]: "direct"},
    operator_principals={os.environ["LAB_OPERATOR_TOKEN"]: "lab-operator"},
    relays={"lab-gateway": agents},
)
uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning", access_log=False)
