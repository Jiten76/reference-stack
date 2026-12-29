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

## What it cannot show

Everything runs on one computer that one person controls. That person can read every key and change
every volume. It shows that the parts work together, not that the notaries are independent.
