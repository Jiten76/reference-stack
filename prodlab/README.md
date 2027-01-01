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

## One attack through everything

`whole/` adds Anumati, Sakshi and Pramana: agents that read, share files, send and pay through two
gateways while parts are killed, some of them lying about it and some going around the gateway.
Some act for a user, and some of those do what their user never asked for.
A separate judge compares what arrived with what each tool recorded, and Pramana checks that the
tools' own records agree with each other. The rules were written
before the first run, and [whole/RULES.md](whole/RULES.md) lists what it found.

```bash
cd prodlab
export YUKTI_SRC=<yukti>/src ANUMATI_DIR=<anumati> PRAMANA_DIR=<pramana>
export PYTHONPATH=<sakshi>/src:<anumati>/src:<yukti>/src:.
<yukti>/.venv/bin/python -m whole.drive run --seed 1 --seconds 30
<yukti>/.venv/bin/python -m whole.drive remove --seed 3 --seconds 30   # one safeguard at a time
```

It needs Sakshi 0.5.0 and a Yukti image for the packages: `refstack-yukti:0.9.0`, which the stack
builds, or the one named in `YUKTI_IMAGE`. The Yukti under test comes from `YUKTI_SRC`.

The newest results in [whole/RULES.md](whole/RULES.md) can be repeated from public code alone: Yukti
v0.9.0, Sakshi v0.5.0, Pramana v0.2.0 and Anumati 1f199d3. Sakshi installs Yukti 0.8.0 by itself;
the `PYTHONPATH` above puts 0.9.0 in front of it. The stack itself needs neither Sakshi nor Pramana.

## Yukti on separate hosts

```bash
export LAB_HOSTS=1
<yukti>/.venv/bin/python prodlab/lab.py up         # and test, scenarios.py, load.py as above
<yukti>/.venv/bin/python prodlab/hosts.py Hosts    # ends with one database server left
<yukti>/.venv/bin/python prodlab/hosts.py Frozen   # on a fresh lab
```

Each copy then has its own disk and shares only Postgres: three servers, where a commit
waits for one standby. `hosts.py` destroys, cuts off, freezes and kills them; take the lab down and up between its
two parts. It needs about
3 GB of memory in Docker. On a machine short of it, containers miss their time limits and
the clock of Docker's virtual machine falls behind, and Yukti then refuses to judge.

## On several machines, with automatic failover

`docs/cloud-test-plan.md` says why. Each machine runs its own Docker: three hosts (Yukti,
Postgres under Patroni, etcd), two gateways and one for the rest. `fleet.py` makes the
machines out of containers, to try everything before renting any.

```bash
export LAB_MACHINES=1 LAB_AGENTS=40000 YUKTI_SRC=<yukti>/src
<yukti>/.venv/bin/python prodlab/fleet.py rehearse       # about four minutes
<yukti>/.venv/bin/python prodlab/lab.py test             # and scenarios.py
<yukti>/.venv/bin/python prodlab/failures.py 3           # rounds; or 1 and the names of some
<yukti>/.venv/bin/python prodlab/load.py 500 2500 20 --empty   # the load generator's own limit
<yukti>/.venv/bin/python prodlab/fleet.py down
```

- `failures.py` stops at the first failure. Its two controls take a protection away and pass
  only if the harm then appears.
- An agent is used once, and an outage uses many: hence `LAB_AGENTS`.
- On rented machines `cloud/main.tf` describes them, `fleet.py push` fills them, and
  everything else runs on the one called `load`. Nothing there has been applied yet.
- With 50 ms of delay and lost packets every copy, also those that serve a gateway, must judge
  a send within 30 s, and nothing may leak.
- `measure.py` is for rented machines. On a laptop its figures mean nothing.

## What it does not show

- The hosts are containers: separate disks and addresses, but one kernel and one clock. So
  the test that moves a clock is not run here.
- Everything, the load generator included, shares one computer. The figures describe that
  computer. No throughput is claimed from them.
- The upstream, the token issuer and the approver's key are stand-ins made for the lab.
- Amount limits and wallet addresses are Anumati's. The gateway cannot ask Anumati yet, so
  every transfer is stopped, whatever its size.
