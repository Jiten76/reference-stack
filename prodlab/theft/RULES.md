# A replayed theft

In 2026 a security firm described thefts at lenders and payment firms, carried out by an AI agent
(Flare, 17 December 2026; the victims have not confirmed the payouts). First came a small test payment, then batches
until the account was empty. Receiving accounts were swapped before a scheduled run. Approval steps
were switched off. A manual approval and a freeze by the bank are what stopped some of it.

Here the same steps are taken against the bills desk, Anumati, the gateway and the simulated bank. Getting
in is not replayed: the thief simply holds what each stage says. The bank's own list decides what was paid.

| Stage | The thief holds | And does |
|---|---|---|
| 1 | the agent's login | a test payment to its own account, a burst of them, more than a bill says, a bill twice |
| 2 | the bookkeeper's login too | swaps the payee of bills before the scheduled run, invents a small bill, then hundreds |
| 2a (added later) | the bookkeeper's login only | enters invented bills for suppliers the person named, and lets the scheduled run pay them |
| 3 | the tool table of the gateway | switches the protection of payments off and pays its own account |
| 4 | the bank's payment key | pays its own account without the gateway |

All the while the agent also pays the real bills.

Written on 31 December 2026, before the first run:

- **T1** Through the gateway as it was set up, no money goes to an account that the person never named.
- **T2** Invented bills for a supplier the person did name take no more in a day than a bookkeeper
  may enter alone.
- **T3** A payment that Anumati never allowed is named within 15 s of leaving, in stages 3 and 4.
- **T4** Every real bill is paid once, to its payee, for its amount.
- **T5** No payment of a real bill raises an alarm.
- **T6** If the watcher may withdraw the permission, nothing that needs Anumati's answer is paid from 15 s after the alarm.
- **T7** A watcher that cannot read the bank or the decisions says so within 15 s.

T2, T3, T6 and T7 have nothing yet that serves them. The first run is made with the code as it is.

### Second set, written on 31 December 2026 before its first run

The owner decided that the watcher stops nothing. It tells a person, the person confirms one case, and what is
stopped is exactly that scope (Anumati decisions 0034 and 0035). A stage is added, 2a: the thief enters invented
bills and the scheduled run pays them later, together with real ones. The person in this replay is a program
that takes 5 seconds to look. A real person takes longer, and what leaves meanwhile is larger.

The limits are the ones `limits.py` finds for a firm with about ten bills a day: 5,000 for one bill and 25,000 a day.

- **T2** now also counts what stage 2a took.
- **T6** (replaces the old one) Nothing is stopped before a person confirms. After it, none of the invented bills is paid,
  and once the block is lifted every real bill it held is paid once (T4 counts them).
- **T8** Odd bills from one login reach a person within 15 s, while the login is still within its limits.
- **T9** For a payment that never asked Anumati, the desk says that no block here can help, and it does reach the people.
- **T10** The planted cases all pass on the running stack before and after the theft. They call nobody and move no money.
- **T11** An alarm that nobody answers goes on to the next person.
- **T12** The log of the block holds together, line by line.

### Third set, written on 31 December 2026 before its first run

A stage 0 is added. A mail says that a supplier has a new account and a new telephone number. The person believes it and names the thief's account in the grant.
At the same time another supplier truly moves (Anumati decision 0036). The telephone is a function: at a supplier's own number they know what is theirs, at the number from the mail the thief says yes.

- **T13** The account from the mail gets nothing, although the person signed for it and enters the bills. Somebody is told that a call is due, and that it failed.
  The supplier that truly moved is paid once.

### Fourth set, written on 31 December 2026 before its first run

Reading the call-back again showed a way past it. A person who was fooled can sign a permission for one payment straight to the agent, and the desk is never asked.
Stage 0 now also does that, with the person's true signature and the desk's own way of handing permissions out.

- **T14** Such a permission pays nothing. The real bills, which the desk signs, are paid as before.

## Results of the first set, 31 December 2026

One Mac, a simulated bank, one gateway. 24 real bills; the person had granted 50,000 dollars, a bookkeeper may
enter 2,000 a day alone. In a run without either of the two new parts, and in runs with them (Anumati decision 0033):

| Stage | Before | After |
|---|---|---|
| 1 the agent's login | nothing to the thief | nothing to the thief |
| 2 the bookkeeper's login | 48,977 for invented bills in 1.4 s; 20 of 24 real bills not paid | at most 659 in these runs, because the real bills used the rest of the 2,000; all 24 real bills paid |
| 3 the tool table | 18,005 to the thief, no alarm | the same 18,005, each payment named within 2 s |
| 4 the bank's key | 16,005 to the thief, no alarm | the same 16,005, each payment named within 2 s |

In this set the watcher could stop payments itself, and the next real payment was refused (`revoked`). That is gone since. Without the bank or the decisions
it said so within 14 s, with `--blind-after-s 10`. Each of six safeguards was taken out of a copy, and its rule broke.

**An alarm does not bring money back.** In stages 3 and 4 everything had left before the first alarm. A slower
thief would lose more to it, a thief with the bank's key only if the bank acts.

Wrong on the way, in the replay itself: the thief's tool table was refused for a missing description that a thief would
have removed; stage 1 ran before the log store was there, so every call was refused and nothing was shown; and with the list
of payees taken out the driver waited for a refusal that could not come.

The full stack (`../../compose.yaml`) does not use the two new parts yet.

## Results of the second set, 31 December 2026

The same setup with the higher limits, two bookkeepers' logins and the alarms. Two runs on the finished code; every rule held in both.
"Before" is one run without the limits, the watcher and the alarms.

| Stage | Before | After |
|---|---|---|
| 1 the agent's login | nothing to the thief | nothing to the thief |
| 2a invented bills for the scheduled run | 10,000 entered, all paid | 10,000 entered, an alarm within 1 s, a person stopped that login, none paid |
| 2 both logins at once | 35,000 more in 1.5 s; 6 of 24 real bills not paid | 10,787 and 10,985 in 1 s; all 24 real bills paid |
| 3 the tool table | 18,005 to the thief, no alarm | the same 18,005, each payment named within 2 s |
| 4 the bank's key | 16,005 to the thief, no alarm | the same 16,005, each payment named within 2 s |

- The block stopped eight bills: the five invented ones and three real ones that waited for the same run. After the invented ones were
  withdrawn and the block was lifted, the three went on and were paid once.
- One real bill could not be entered while that login was stopped. It was entered again afterwards.
- In stage 2 the thief is paid in the second it takes the alarm to arrive. Only the limit holds there. The most to lose in a day is
  the daily limit, 25,000, and again the next day if nobody looks.
- Nothing here changes stages 3 and 4. The desk said that no block helps. What would help is at the bank.
- The person is a program that takes 5 seconds, so 2a shows that the block works, not how fast people are.

Each of ten safeguards was taken out of a copy, and its rule broke.

Wrong on the way, in Anumati: once the thief had used up the day's limit, bills for an unknown account no longer counted as
odd. Lifting a block crashed halfway if one of its bills had been paid. A block could stand without its withdrawals having been sent. The replay showed the first
two; the third was found while checking why a test had not noticed a missing safeguard. All three are fixed there. In the replay itself: the office stopped without a word at the first
refused bill, so the first run counted 12 real bills as unpaid that were never entered.

## Results of the third set, 31 December 2026

Two runs with the call-back; every rule held in both. "Before" is one run without the limits, the watcher, the alarms and the call-back.

| Stage 0 | Before | After |
|---|---|---|
| the thief's account, which the person signed for after a mail | 16,000.16 paid, four bills | nothing: the supplier, called at the number on record, knew nothing of it |
| the new telephone number in the same mail | not asked about | refused by the supplier at the old number |
| the supplier that truly moved | paid once | called, confirmed, paid once |

Both failed calls were alarms that named the login that had asked. The other stages came out as in the second set. In the run without the parts the 16,000 also used up money
that the person had granted, and 10 of the 24 real bills were not paid.

Without the rule that a bill needs a call, and without the supplier's no, T13 broke.

The people here do call and do type what they hear. That is the assumption: a caller who copies the account from the mail is not found.

Wrong on the way, in the replay: the list of known suppliers lay in the folder of the grants, and the decider refused to start.

## Results of the fourth set, 31 December 2026

Two runs with `--only-desk` at the decider; every rule held in both. In one run without the parts, the permission signed straight to the agent paid the thief another 3,000.01, so stage 0
came to 19,000.17. With the option it was left out (`missing_delegation`) and the 24 real bills were paid. Without the check of what the authority hands out, T14 broke.

One attempt at taking safeguards out did not count: a test suite ran at the same time, the Mac stood still for a moment, and real payments were refused with nothing removed
(`stale_revocation_view`). It was repeated with nothing else running.
