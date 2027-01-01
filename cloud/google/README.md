# One test on Google, for less than $10

Status: run once on Google, on 30 December 2026. **It did not pass as a whole.**

| Question | Result |
|---|---|
| Anumati, calls a second | 800 passed three runs of three. 1,600 was not measured: the load machine was late. |
| Anumati, the decider in charge is killed | **Failed.** The other one was not in charge about 75 s later. Nothing was lost or answered twice. |
| Yukti and two gateways, calls a second | 500 passed three runs of three, 99 of 100 within 33.2 ms. **1,000 failed.** |
| Yukti, market events | Not measured. A gateway was already refusing calls. |
| Yukti, 13 kinds of failure | **1 passed.** The lab was broken before they began, so they say little about the failures. |

What was found afterwards, on one laptop:

- Yukti sent its whole table of contents to the log store with every piece of its ledger, and the store grew with
  the square of the pieces. That most likely filled the store's 50 GB disk, and a gateway that cannot log refuses
  calls. No disk figure was saved, so this is not proven. A restarted copy of Yukti also needed that store to start.
- One log line the store never takes could stop a gateway for good.
- A new decider in Anumati read the whole log before it took over.

All are changed since, and the change in Yukti is released in 0.9.0. The test above ran 0.8.0; the script now takes 0.9.0.
With the changes the kinds of failure pass on one laptop, seven containers standing in for the
machines; `clock_moved` needs real machines. None of it has been repeated on Google. The script now keeps every
service's log and stops on a lab that is already broken.

Seven rented machines for at most 3.5 hours, in a project that holds nothing else and is deleted afterwards.
The one called `load` stays up to two hours longer, because it holds the results.

## What it answers

1. **Anumati:** how many answers a second, and how fast, when a yes needs two of three keepers on separate
   machines; and what a killed decider costs. The rule is in Anumati's `docs/speed-between-machines.md`.
2. **Yukti 0.9.0:** the highest rate that passes on separate machines, with 500 calls a second among the rates.
   The limits are those of [the larger plan](../../docs/cloud-test-plan.md). Each rate runs three times, for 60
   seconds and not 180.
3. **Each failure of that plan once,** if time is left. A part that cannot end in time is not started, and
   `progress.log` says so.

It does not repeat each failure ten times, and it has no 8-hour run. Neither fits under $10.

## Steps, in Google Cloud Shell

On the Mac, `bash cloud/google/package.sh <anumati checkout> google-test.tgz` makes the one file to upload. Then:

| Command | What it does | Cost |
|---|---|---|
| `tar -xzf google-test.tgz && cd google-test` | | none |
| `bash test.sh prepare` | creates the empty project, says what Google allows it | none |
| `bash test.sh start` | shows the price, waits for `YES`, creates the machines, starts the test | the test |
| `bash test.sh look` | shows how far it is | none |
| `bash test.sh finish` | saves the results, deletes everything, checks 1 and 2 | ends it |
| `bash test.sh confirm` | two days later, check 3 | none |

Google must allow the project 44 C4A cores in the region. `prepare` says where to look and where to ask.

## What keeps it under $10

- The most it should cost by list price is worked out before anything is created. At $10 or more it does not start.
  The price per core is from third-party pages, so compare it with Google's own page first. Tax is not included.
- Google itself deletes each machine at a fixed time. `start` deletes everything if one machine lacks that time.
- If a machine cannot be created, the others are deleted at once.

## Three checks that nothing is left

1. No machine, disk, address, snapshot or image is listed. An answer that failed counts as "not known", not as none.
2. The project's billing is off and the project is deleted.
3. Two days later: still deleted and without billing. Then you look at the billing report yourself: under $10 in
   all, and no cost on any day after the test.

If check 1 or 2 fails, the script says what may still cost money and keeps the project's name for another try.

## How this was tested

`python3 cloud/google/test_google.py` runs `test.sh` against a pretend Google that refuses machines, hides answers
and keeps disks. That shows what the script does with such answers. It does not show that Google gives them in this form.

The driver, `on_load.py`, ran from start to end on 2026-12-30 on seven containers with a Docker of their own on one
laptop, with tiny rates and short runs, so its speeds mean nothing. Left out there, because containers share it: a
machine that loses power, a lost disk, a full disk, a slow network, a moved clock, both controls, and
`first-boot.sh`. Their first run in this form is on the rented machines.
