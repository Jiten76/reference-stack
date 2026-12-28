# Plan: test Yukti on separate machines

Status: 2026-12-27, on hold and not run. The preparation is built and was run on a laptop.
Nothing has been created or paid for, so nothing here shows how the stack behaves on
separate machines.

**Part 3 no longer waits for the database trips.** The preparation showed 13 to 20 trips for
each request, one after another. Since 2026-12-25 it is 2 for a send, 3 for a read, at most 4
when a file or a hand-off passes data on, and 2 for a batch of 50, counted on the wire. What
now limits events sent one at a time is the wait for the standby's disk in each commit. Batches
share it. How long it takes on rented disks is the first thing part 3 has to measure.

## What it should settle

1. Does everything shown in `prodlab/` on one laptop also hold on separate machines, with
   real networks, disks and clocks, and a real failover tool instead of a person?
2. How much does it carry? No figure from the laptop can be used: the same code gave a median
   of 0.05 s in one run and 4.7 s in another.

## Machines

AWS, Oregon (us-west-2), three availability zones, ARM like the laptop. No burstable types:
their speed changes with use.

| Machine | Type | Runs | $/hour |
|---|---|---|---|
| host-1, -2, -3, one per zone | c7g.2xlarge | A Yukti copy, a Postgres server, etcd and Patroni (failover) | 0.870 |
| gateway-1, -2, in two zones | c7g.xlarge | A gateway pool each | 0.290 |
| support | c7g.xlarge | Token issuer, object store, the destination that records what arrives | 0.145 |
| load | c7g.2xlarge | The load generator only | 0.290 |
| Disks, 10 x 50 GB gp3 (a separate one for each database) | | | 0.055 |
| Public addresses, 7 | | | 0.035 |
| **Total** | | 44 vCPU | **1.69** |

## Cost

| Part | Hours | Machines | Traffic between zones |
|---|---|---|---|
| 1. Rehearsal | 2 | $3.40 | under $1 |
| 2. Failures | 4 | $6.70 | $1 |
| 3. Speed | 4 | $6.70 | $6 |
| 4. Long run | 8 | $13.40 | $5 |
| **Expected** | **18** | **$30** | **about $13** |

**Expected: about $45. Ceiling: $100**, which leaves room to repeat every part once. At the
ceiling the work stops and the owner decides.

- Machine prices are on-demand list prices from a third-party price page; the disk price is
  the example rate on AWS's own page, the address price ($0.005 an hour) is from memory. All
  are checked in the AWS calculator before anything is created. Tax is not included.
- Traffic is the least certain figure. It assumes about 9 KB between zones per event, at
  $0.01 per GB in each direction. The rehearsal measures it and this table is corrected.

## Before any money is spent

All of this is built and run on the laptop first.

1. Addresses, passwords and the way to stop a machine become settings. Today `lab.py` assumes
   127.0.0.1 and the passwords are fixed text, which is not acceptable on a rented machine.
2. Patroni and etcd run the three Postgres servers, with synchronous replication. The
   failures below (`prodlab/failures.py`) must pass with Patroni choosing the new primary, on
   machines made out of containers. A clock can only be moved on rented machines.
3. Terraform describes the machines. `validate` passes (2026-12-25, AWS plugin 6.75.0), which
   does not show that AWS accepts them. `plan` is shown to the owner before `apply`.
4. A second independent review, of the fixes made after the first one.
5. The load generator is tested against an empty target, to know its own limit. On the
   laptop it kept its times at the highest step, but the figures varied between runs, so on
   the rented machine this is repeated before each step.

## Part 1: rehearsal

Create everything, run the 12 lab checks and 6 scenarios, destroy everything, list what is
left (it must be nothing), compare the traffic and price with this plan.

## Part 2: failures

Each is run 10 times under load, the last control once: it leaves every agent held. After each, every confirmed read must be known to every copy,
and the destination's own record must show that nothing left that should not have.

| What is done | Passes when |
|---|---|
| A host is forced off, with its Yukti copy and database | Nothing confirmed is lost; the other copies judge again within 30 s |
| The disks of its Yukti copy and its database are lost. The etcd disk is kept | The same |
| The primary is killed; Patroni picks the next | The same |
| The primary is cut off from the other two, and still reachable by its own Yukti copy | That copy refuses. It never allows from old data |
| The primary is cut off from one standby but not the other | At most one primary finishes commits. The copy beside that standby cannot reach the primary, so it refuses |
| A Yukti copy is frozen during the switch, with sends waiting | None allowed |
| A machine's clock is moved by 1 s, then 3 s, both ways | Order kept, or refused. Never allowed wrongly |
| 50 ms of delay and 1% loss between zones | Slower is acceptable, a leak is not |
| A database disk fills up | Refused with a clear reason; works again once there is room |
| Copies are replaced one at a time under load | No confirmed read lost, no send wrongly allowed |
| etcd loses two of three members | No second primary |
| **Control:** the commit check taken out | The leak must appear. If it does not, the test proves nothing |
| **Control:** synchronous replication off | Reads are lost, noticed, and the agents held |

One wrong ALLOW, or one confirmed read lost without notice, fails the part. It is not repeated
until it passes: the cause is found first.

## Part 3: speed

Rates go up in steps: 100, 300, 500, 1,000 and 2,000 calls/s, and 500, 1,500, 2,500 and 5,000
events/s; then both together. Three minutes a step after one of warm-up, each step run three
times. Then the highest rate that passed is repeated with 1,000, 10,000 and 100,000 agents
declared.

| Measure | Limit for a pass |
|---|---|
| Calls: 99 of 100 answered within | 250 ms |
| Events: 99 of 100 batches answered within | 1 s |
| Failed or refused | under 0.1% |
| Leaks that reached the destination | 0 |
| Load generator late by | under 50 ms, or the run does not count |
| The generator against an empty target, 99 of 100 | under 50 ms, or the step is not measured |
| Difference between the three runs | under 20%, or it is reported as unstable |

The answer is the highest step that meets all limits, whatever it is. The cost of the commit
check is measured by running one step with and without it in turn.

## Part 4: long run

Eight hours at half the highest rate that passed, with a copy replaced every hour and one
failover. Memory, open connections, disk use and delay must be level at the end, and every
ledger must verify whole.

## Keeping the bill and the machines under control

- Every machine deletes itself after 10 hours, whatever happens to the laptop or the session.
- Everything carries one tag. After each part it is destroyed and the account is listed for
  that tag and for loose disks and addresses.
- Alerts at $50 and $100. AWS updates billing data only about daily, so alerts are a second
  line. The 10-hour limit is the real one.
- No machine accepts connections from the internet except SSH from the owner's address.
  Inside, only the three hosts reach the databases and etcd.
- Each machine gets only the passwords and keys it uses. The load machine gets all.
- Only made-up data. Keys and passwords are made for each run. No model is called.
- The unpublished code is copied to these machines and deleted with them.

## What is kept

Raw results, the exact commits, the Terraform files and a script that repeats the run go into
this repository. No figure is published before the owner approves it, and then only with the
machine types and the date.

## What it will still not show

- Loss of a whole region.
- Real agents or a customer's traffic: load is generated.
- A hardware security key, or the money checks in Anumati, which this test does not include.
- Weeks of operation, upgrades by other people, or an outside security test.
- Encryption between Yukti and the gateway inside the private network: the lab uses plain
  HTTP there. The database connections are encrypted and verified.

## What the owner decides

1. The ceiling: $100.
2. Which AWS account. It needs room for 44 vCPUs of standard machines; new accounts often
   have less, and raising the limit can take a day or more.
3. That the unpublished code may be copied to rented machines.

Approval to build the preparation is not approval to spend. `apply` is asked for separately.

## Sources, read 2026-12-24

- [c7g.xlarge](https://www.doit.com/compute/spot/us-west-2/c7g.xlarge) and
  [c7g.2xlarge](https://www.doit.com/compute/spot/us-west-2/c7g.2xlarge) prices in us-west-2
- [Disk prices](https://aws.amazon.com/ebs/pricing/)
- [Traffic between zones](https://aws.amazon.com/blogs/apn/aws-data-transfer-charges-for-server-and-serverless-architectures/)
- [How often billing data is updated](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-best-practices.html)
- [Patroni replication modes](https://patroni.readthedocs.io/en/latest/replication_modes.html)
