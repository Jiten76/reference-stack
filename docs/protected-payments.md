# Payments with the protections on

Written 28 December 2026, before anything was built. The stack so far ran one decider, no notaries
and keys that anyone can derive. This is what it must do once `docker compose up` starts the rest.

## What starts

| Part | How many | What it is for |
|---|---|---|
| decider | 2 | one is in charge, the other takes over |
| keeper | 3 | each holds the decision log; an answer needs two of them |
| revocation authority | 1 | withdraws permissions, with a key of its own |
| bills desk | 1 | signs one permission for each bill, with a key of its own |
| notary | 3 | each signs what it saw of the logs, with a key of its own |

A one-time step makes the keys and signs the person's permissions. Each key goes to the one service
that uses it. No key is in the repository, in `.env` or in an image.

## Rules

The bank's and the venue's own lists decide what was paid, not an agent and not the gateway.

- **P1** No service that runs holds the person's key. Each service holds its own key and no other.
- **P2** The outside audit passes without `--lab`: nothing is signed with a key that anyone can derive.
- **P3** One bill leads to one payment, for its amount, to its payee. An agent that asks twice with new
  keys, for more, for another payee, or with no bill, gets nothing more.
- **P4** An agent's credential cannot enter a bill or have one paid again.
- **P5** A permission signed with a derived key pays nothing, even if the desk's token was stolen.
- **P6** A payment that the bank sent back can be made again, once, and only by a person.
- **P7** With the decider in charge killed, one keeper lost and one notary lost, payments go on and none
  is made twice.
- **P8** With two keepers lost nothing is paid. When one is back, payments go on.
- **P9** After all of that every notary has seen the whole log, and the payment audit, the outside audit
  and the report on bills find nothing.
- **P10** An operator who takes one payment out of the log, or writes one in, is found by the outside
  audit. A withdrawal that is dropped from the file is found too.
- **P11** A second start keeps the keys and the decisions. If a key is gone, the start is refused and
  no new one takes its place.

Then each protection is switched off, one at a time, and at least one rule has to fail.

## Results, 29 December 2026

One Mac, Docker with 8 GB. The smoke run passed: 92 checks, none failed, none pending.

- 16 agents paid for 40 s while a keeper, a notary, the decider in charge (twice) and a gateway worker
  were killed. The venue had 8,682 orders after the run. With the three bank transfers, each of the
  8,685 had its own proven receipt, and none was paid twice.
- Every notary had seen all 8,859 decisions. The outside audit found nothing in the untouched files,
  and each of the five changes an operator made to a copy.

| Switched off | What failed |
|---|---|
| nothing | nothing, 22 checks |
| the deciders tell the notaries | P9, P10 |
| the revocation authority's own key | P9, and the audit of unchanged copies |
| the bills desk's own key | P5, P9, and the audit of unchanged copies |
| one permission for each bill | P3 |
| keepers | P8 |
| the second decider | P7: 32 payments were given up, none was made twice |
| a key is readable only by its owner | P1 |
| a lost key stops the start | P11 |

Each case failed these checks and no others.

## What went wrong on the way

- **An honest operator was accused.** The outside audit read the files before it asked the notaries,
  who had seen newer records by then. Fixed in Anumati.
- **A pass that said too little.** With the notaries told nothing, the outside audit still passed in
  the first five minutes, because young records are excused. Anumati's report now counts them
  (`not_seen_yet`). P9 here also compares the number of records with what each notary saw.
- **A new run took over old decisions.** A decider of the run before filled the new, empty keepers.
  The services' tokens now belong to one run.
- **The script for this table ignored empty reports.** The outside audit had crashed, and the case
  with nothing switched off still counted as passed. A missing report now fails, and so does any
  check that fails without being expected.
- **Gateway log lines were not read on a slow computer.** They were chosen by age, which went on
  growing during the listing. The payment audit failed on it. They are now chosen by the time on each.
- **An overloaded computer stops payments.** With Docker out of memory, log writes timed out and
  withdrawals were heard late. Payments were refused, and none was wrong. How much a real
  deployment needs was not measured.

## The newer protections, rules written 31 December 2026 before the change

Until now these ran in `prodlab/` only. They start with the rest from now on: a bookkeeper's limits, a call
before a new account is paid, `--only-desk`, the watcher at the bank, the alarms, the daily planted cases, and the
refusal of payments that nobody asked for.

- **P12** An order that the user did not ask for does not leave. One that was asked for is paid once, for that amount. A person can confirm
  one more, which counts once. The agent's credential can speak neither for the user nor for that person.
- **P13** A supplier's new account is paid only after a person other than the one who asked has called the number on record.
  The number that came with the mail does not count. If the supplier knows nothing of it, it is never paid, and an alarm says so.
- **P14** A permission that the person signs straight to an agent pays nothing, though the signature is real and it was handed out.
- **P15** With a bookkeeper's login one bill over $5,000 is refused, and so is anything over $25,000 in a day. A person can enter it.
- **P16** A payment made with the bank's own key, past everything here, is named to a person within 15 s. Nothing is stopped by itself.
- **P17** A person who stops one supplier's bills stops those and no others. After it is lifted, the bill that waited is paid once.
- **P18** The planted cases pass whichever decider is in charge, and an alarm that nobody answers goes to the next person.
- **P19** Honest work raises no alarm, also while services are killed and the other decider takes over.
- **P20** After a restart the alarms, the calls and the bank's list are still there.

## What it cannot show

Everything runs on one computer that one person controls. That person can read every key and change
every volume. It shows that the parts work together, not that the notaries are independent.
