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
| watcher | 1 | compares the bank's own list with what was allowed, every two seconds (since 31 December) |
| alarms | 1 | keeps each alarm until a person answers it, and tells the next person if nobody does (since 31 December) |
| daily test | 1 | one planted case for each rule, every day (since 31 December) |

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
- **P21** (added the same day, before its check) The daily test's own logins, which lie in a service that always runs, enter no bill, withdraw none
  and use up nobody's permission. They file no alarm in another service's name. Whoever enters a bill with them is noticed.

### Results, 31 December 2026

One Mac, Docker with 8 GB. The smoke run passed: 111 checks, none failed, none pending.
16 agents paid for 40 s while services were killed. After the run the audit matched 6,227 orders and transfers to 6,227 receipts, and every notary had seen
all 6,623 decisions. The two payments made with the bank's own key were named to a person after 1.9 s. One last change to the check
of P21, the order of two steps, was made after this run and tried by itself, with the protection on and off.

Then the newer protections were switched off, one at a time. Each case failed these checks and no others.

| Switched off | What failed | What was seen |
|---|---|---|
| the gateway asks whether the user wanted it | P12 | seven orders reached the venue where two were wanted |
| somebody calls the supplier | P13, P18 | $494.82 went to the thief's new account |
| a permission has to come from the bills desk | P14 | the payment that a person was talked into signing was made |
| a bookkeeper's limits | P15, P18 | a bill over $5,000 was entered, and more than $25,000 in a day |
| the watcher at the bank | P16, P18 | two payments made with the bank's own key, and nobody was told |
| a second person for an alarm | P18 | the alarm was told to the first person only |
| the daily test asks both deciders | P18 | it failed on the day the other decider was in charge |
| the test's logins are known as such | P21 | a bill was entered with one, a real bill was withdrawn, and a real permission was used up, so the bill could not be paid |
| the bank's list is on disk | P20 | the bank had forgotten its three transfers |

The older cases in the table above were run again and failed the same checks.

### What went wrong on the way

In the parts themselves, all fixed, each with a test that fails without the fix:

- **A thief could keep a theft from the people.** The daily test held the watcher's credential for alarms. With it, or with the desk's, somebody could file the alarm
  about a theft before the watcher did, as a planted one. The watcher's own alarm then counted as known, and nobody was told.
- **The daily test's logins could be used on real bills.** They could enter one, withdraw one, and use up a permission.
- **The gateway answered HTTP 500 to a repeated payment.** One payment was sent 32 times at once. One of the repeats asked what had become of it at the moment
  in which the first was answered. It was paid once, but that caller got no answer about it.
- **The gateway read its certificate file once.** When the file was replaced every call failed until a restart. It now reads a new file, and keeps the old one if the new one cannot be read.
- **The bills desk and the alarms did not start** in a directory that did not exist yet, and the daily test asked one decider only.

In the checks, which had passed while they proved less than they said:

- **"Payments are made again" looked at Anumati's yes, not at the venue.** After the restart nothing arrived there, because of the certificate, and it passed. It now counts the order at the venue.
- **"Refused for the bookkeeper and the person" showed the person's result twice.** With the protection off the bookkeeper's bill for the thief went through and the check
  did not say so. It failed for another reason, a crash. Every try now has a bill and a result of its own.

## What it cannot show

Everything runs on one computer that one person controls. That person can read every key and change
every volume. It shows that the parts work together, not that the notaries are independent.
