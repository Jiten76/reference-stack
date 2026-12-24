# Production lab

Three copies of Yukti, two gateway pools and an object store in containers, broken on
purpose. The proof that a call was stopped is the destination's own record of what arrived.

```bash
export YUKTI_SRC=<yukti>/src
<yukti>/.venv/bin/python prodlab/lab.py all        # build, test, take down
<yukti>/.venv/bin/python prodlab/scenarios.py      # while it is up: prediction market, custody
<yukti>/.venv/bin/python prodlab/load.py 300 0 8   # calls/s, events/s, seconds, [--kill]
PYTHONPATH=$YUKTI_SRC <yukti>/.venv/bin/python prodlab/scale.py   # no lab needed
```

`FLOW_GUARD=off` starts the gateways without the check. The leak tests must then fail; if
they pass, they test nothing.

## What it does not show

- Everything, the load generator included, shares one computer. The figures describe that
  computer. No throughput is claimed from them.
- The upstream, the token issuer and the approver's key are stand-ins made for the lab.
- Amount limits and wallet addresses are Anumati's. The gateway cannot ask Anumati yet, so
  every transfer is stopped, whatever its size.
