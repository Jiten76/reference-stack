"""Withdraws the one planted permission that the daily test needs to see refused as withdrawn. Again is no harm."""
import json
import os
import sys
import urllib.request

grant = json.load(open(sys.argv[1]))["names"]["revoked"]
req = urllib.request.Request("http://authority:8096/v1/revoke", json.dumps({"grant": grant}).encode(),
                             {"Authorization": f"Bearer {os.environ['ANUMATI_OPERATOR_TOKEN']}"})
with urllib.request.urlopen(req, timeout=10) as r:
    print(f"withdrawn: {grant} ({r.status})")
