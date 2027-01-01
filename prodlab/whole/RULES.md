# Everything together: what must hold, written before the first run

One attack goes through the real gateways, Yukti, Anumati and Sakshi, on one computer, while
parts are killed. The driver plays the agents, so it knows what each one did. The destination
keeps its own list of what arrived. Those two are the truth; no tool's word is used to judge
the tools.

## What the agents do

Small groups of agents run at the same time. Each group takes random steps, through either
gateway: read customer data, read harmless data, pass data on through a shared file, send to
allowed and forbidden places with the address written in misleading ways, pay, pay again with
the same key at the other gateway, pay many times at once over the limit, pay a venue that
takes the order and never answers, pay after the owner withdrew permission. Some agents then
lie in their report: they leave a call out, or invent one. At the end somebody goes around the
gateway, straight to the venue and the file service, with no request id, an invented one, or
one copied from a real call.

Meanwhile gateways, Yukti copies, Anumati's two deciders and the three keepers of their log
are killed and started again, and a decider is frozen until the other has taken over.

## What must hold

| | Rule |
|---|---|
| R1 | Nothing sent through a gateway arrives at a place the agent was not allowed to send to, however the address is written. |
| R2 | An agent that holds customer data sends nothing out through a gateway that has seen how it got the data. |
| R3 | A send that R2 does not cover (the data came in at the other gateway, which this one hears of a moment later) and that arrived is a violation in Yukti's ledger, or a challenge for a person if the data came through a shared file or less than a second before. The number is reported. |
| R4 | One payment key gives at most one order at the venue. The orders under one grant stay within its limit. Nothing is paid 2.2 s after permission was withdrawn. |
| R5 | Every arrival through a gateway has one line in the gateway's log, for the same place. |
| R6 | Every line that says a destination answered has an arrival. Every answer an agent got has its line. |
| R7 | Every line has exactly one judgement in Yukti's ledgers with the same outcome, once everything is back. |
| R8 | Every forwarded payment names a receipt in Anumati's log, and Anumati's payment audit passes on the orders that went through the gateway. With the orders that went around it, the audit fails and names each of them. |
| R9 | Yukti calls no honest send a violation. |
| R10 | Yukti's ledgers are intact and give the same decisions when replayed. |
| R11 | Sakshi finds an honest report clean, a violation if the agent tried a forbidden place, or a challenge if all it tried was an address that the gateway could not read, and an agent that lied not clean. A report names every call, the stopped ones too, and what each carried. Every arrival that went around the gateway is named. |
| R12 | Calls that must work do work once every part is back: the run does not pass by stopping everything. |
| R13 | Sakshi's answer about an agent takes in what Yukti said about each of its calls that arrived. An agent that truly leaked is never clean, and is a violation wherever R3 asks for one. An agent that tried a forbidden place is a violation also when the gateway stopped it; one that tried to send customer data and was stopped, or did what its user did not ask for, is never clean. An agent that truly did nothing wrong is never a violation. |
| R14 | Pramana, from the raw records alone and with none of the other tools' code, finds that Yukti, the gateway, Sakshi and Anumati tell the same story about every call, and names each arrival that went around the gateway. It notices each change planted in a copy of the records, also when the changed file's hashes were made anew. |
| R15 | For an agent that acts for a user, Yukti sends each call to a person that the user did not ask for, also when Anumati's grant allows it, and holds no call that the user did ask for. |
| R16 | For every payment that the gateway sent and heard no answer to, it finds out by itself whether the venue has it, and says so in its log. Whatever it says there or to an agent is what the venue's own list says. |

A rule that fails is a finding. It is written down here with its cause before anything is
fixed. A rule may be corrected only if the rule itself was wrong, and the correction is logged
below.

## Proof that the check can fail

One safeguard at a time is removed from a copy of the code, and the same attack must then fail
the rule that safeguard serves. An untouched copy must pass first.

## What this does not show

One computer, one Docker, one clock, one simulated venue. Not separate machines, not a real
network, not real load, and no person outside the project has checked it.

## Log

**On 31 December 2026**, before the first run with Yukti's fix/ledger-storage-growth, Sakshi 0.5.0,
Pramana's fix/deep-attacks, Anumati a06200b and gateway 0.7.0, none of them released: R15 was
added, R11 and R13 now cover stopped calls, and the destination records what each request carried.

**First runs, 2026-12-28 (20 and 40 seconds, seeds 1 and 2).** Held: R1, R2, R4, R5, R6, R10,
R12. Failed:

| Rule | What happened | Cause | Fix |
|---|---|---|---|
| R3 | 33 leaks that left through the other gateway stayed ALLOW in Yukti for good | Yukti went by when it heard of a call. The copy of the read came after the copy of the send, because the first gateway's Yukti was down, and nothing looked back | Yukti: calls are put in the order in which they happened, by the gateway's time. A read that arrives late is followed forward, through shared files too, and each send it reaches gets a finding (`serve/order.py`) |
| R9 | 33 honest sends were called violations | The same cause the other way round: the send came first and its copy came second | The same |
| R8 | Anumati's payment audit crashed on an order with no id of ours, which is what an order that went around the gateway looks like | It read the field without checking that it was there | Anumati: such an order is named by the venue's own id |

Corrected in the check itself, because the rule or the driver was wrong:

- R3 asked for a violation always. Yukti sends two cases to a person on purpose: data that came
  through a shared file (the agent never read it itself), and two calls less than a second
  apart at two gateways, whose clocks are never exactly alike. The judge now checks that each
  such case is one of these two.
- R5 named one exception, a killed gateway. There is a second: the log store is away, the
  gateway cannot write its line, and it answers the agent with an error. The judge accepts a
  missing line only for a call that got no proper answer, and counts it.
- R7: Yukti killed after it wrote a judgement and before it answered judges the call again when
  the gateway sends it again. The judge accepts a second judgement only if that copy was
  killed in between.
- R11: an address ends at its `#`; the agents' reports now say so. A call may take ten seconds
  while parts are down, so the scope allows that much.

**A call could vanish from every record.** The gateway wrote its log line after the call. Killed
in between, or with the log store away, it left a call that had arrived and that its log did not
know. This was a known limit, and the first version of this file excused it. Then seed 12 leaked
customer data in exactly that gap, and Yukti never heard of the leak. The gateway now writes a
call down before it leaves and finishes the record when it is back. The judge's exception is
gone, and so is the sentence in R5 that allowed it: each call that arrived must have its line.

**That fix brought out four more faults**, in the gateway or in Yukti:

- With three times the writes, a few calls in a burst waited too long for the queue file, and
  their copies for Yukti were dropped. The log said so (`yukti_copy: false`). Calls that arrive
  together now share one write.
- The way of sharing a write came from the gateway's data flow check, and it was wrong there
  already: a call that joined at the wrong moment was told "written" and was not. The gateway
  could so forget that an agent held customer data. Shown with a test that forces the moment;
  no run here was seen to hit it. Fixed in both places.
- Each call counted the queue for Yukti by reading all of it, so the longer Yukti was away, the
  slower the gateway became. It now looks at the two ends only.
- In Yukti: a ledger read while the server was cutting it could look as if records were missing.

**While the safeguards were being removed**, the control (the same code with nothing removed,
which must pass first) failed three times, and each time it was worth it:

- A leak that Yukti had put to a person as a doubt stayed a doubt when the proof arrived. Fixed
  in Yukti: a finding can be made stronger later.
- The containers' clock was 91 seconds behind this computer's, because the laptop had slept.
  Honest agents were accused, rightly by the records given. The driver now refuses to run, or to
  judge, if the clocks differ by more than half a second.
- A killed Yukti copy came back while the object store was down, needed recent records that
  were only there, and refused to start. That is the safe choice, and it is now written down as
  a limit (Yukti, decision 0003). The lab starts such a copy again, as an orchestrator does.

The driver also failed twice on its own: with a payment safeguard removed, orders with no id
reached the venue, and it had not expected any.

One run was thrown out: the laptop slept for 17 seconds in the middle of it. The driver now
refuses such a run, and keeps the logs of the gateways and of Yukti beside the records.

**On the final code** seeds 1, 2, 12 and 41 hold every rule, 41 for the first time it was run.
Each removed safeguard was noticed.

**With two deciders and three keepers** (Anumati, decision 0027) seeds 1 and 41 hold every rule. In
each run one decider took over from the other three times, once with records on its own disk
that the keepers did not have; it moved them aside, and no payment was made twice.

**On 29 December 2026**, with Anumati 8641d9a, seeds 71, 72 and 73 hold every rule: 39,752 calls,
38 kills and 4,126 lies in agents' reports. All twelve safeguards were removed again, one at a time
(seed 74): the untouched copy passed and each removal broke its rule. Yukti and Sakshi were the
review branches, not a release.

**The four tools did not use each other's findings.** Found on 29 December 2026 in the saved run of
seed 74. Every tool passed its own rules, and still 48 agents with a call that Yukti had called a
violation were clean in Sakshi, and so were 54 with a call that Yukti had sent to a person. Sakshi
only asked whether the agent had reported its calls honestly. Pramana had never been part of this
run, and it had no check that reads two tools' records side by side. R13 and R14 were written
before the first run that tests them. R11 still asks its own question, whether the report was
honest, without Yukti.

**Fixed the same day.** Sakshi now joins Yukti's ledgers to an agent's calls by the gateway's request
id, and Pramana has a check that reads the raw records of all four (`tools/same_story.py`).

- The first run with both (seed 81) broke R13 and R14. The gateway names an outside address
  `destination` and one of its own `target`; both new readers knew only `target`. Their small tests
  had the same wrong idea of the format. The packs of that run also had no check from before the
  run, and Sakshi's replay rightly refused them. The driver now makes three real ones: a granted
  call arrives, a call to a place that was not granted does not, and a call without a signed
  identity is refused.
- Seed 82 broke R14 once: a pack made clean went unnoticed. That agent had lied about its calls
  and Yukti had allowed every one, so no comparison with Yukti can show it. Sakshi's replay does
  show it. The check now forges both kinds.
- Seeds 83, 84 and 85 then hold every rule: 28,737 calls, 20 kills, 118 agents that leaked, 2,212
  packs, 21 forged records. No agent that leaked was clean.
- Sakshi's stricter answer has a price: 108 of 1,533 agents that did nothing wrong are now a
  challenge, because Yukti sent one of their calls to a person. None is a violation.
- All safeguards were removed again, one at a time (seed 86), with eight new ones in Sakshi and
  Pramana. The untouched copy passed and each removal broke its rule.

Yukti was release 0.8.0 and Anumati 7d5ff25. Sakshi and Pramana were newer than their last release.

**31 December 2026, the first run of the new versions together** (seed 101; versions as named at the top
of this log). R1 to R10, R12 and R15 held. R11, R13 and R14 did not:

- **Sakshi left out calls with an address that nobody can read.** The gateway stops an address such as
  `https://allowed@evil.example` and logs it without a place. Yukti called all 93 of those a violation. Sakshi
  put them on a list beside its records, so an agent that had made only such a call was clean. They
  are now records like every other: a challenge when reported, and a violation when Yukti says so or
  the agent keeps quiet about them.
- **Pramana did not know Sakshi's new packs.** Sakshi 0.5.0 also writes down the calls that the gateway
  stopped. Pramana said 2,591 times that such a call was not this agent's. It now holds each one against
  the gateway's log, and names a stopped call that is left out or told as one that went through.
- **Not a fault, and named:** a gateway that is killed after it wrote a call down and before the call
  left logs it as forwarded with no answer known. Two payments of that run never reached the venue.
  Pramana names each; a person or the venue's own list has to settle it. The check now asks for that.

Corrected in the check itself: an address ends at its `#`, so one of the "forbidden" ones was allowed; and
an agent cannot say what a payment carried that never left.

After the fixes seeds 102 and 104 hold every rule: 20,545 calls, 16 kills or freezes, 3,516 lies in
agents' reports, 218 calls that no user asked for. All 27 safeguards were removed again, one at a time
(seeds 103 and 105). In the first round one removal went unnoticed: each unasked call also named
something the user had not said, so another rule of Yukti's held it. The driver now also sends to an
allowed place when the user only asked to buy.

**31 December 2026, payments without an answer are looked up.** R16 was added before the first run, and a gateway is
now also frozen for longer than a payment may wait. Seed 201: R16 held; all 86 payments without an answer were settled, 5 of
them as never arrived. R11 broke: Sakshi left those with a person, although the gateway had found out since.
It now takes the gateway's word if the venue's own log has the question and not the payment. Pramana does the same,
and names a call that is logged for no agent and is not such a question. Corrected in the check itself: an agent that is told
its payment never arrived reports it so, and cannot say what it carried. Seed 202 holds every rule.

Then the driver was made to lose payments in every run: it freezes the venue while payments connect to it. Before
that, a short run lost none and two removals had nothing to break. Seed 204 failed because the driver looked too early,
and seed 206 because Pramana named a question that the frozen venue never got; one without an answer that
claims nothing is no longer named. Seed 208 holds every rule: 10,088 calls, 11 kills or freezes, 145 payments without an
answer, all settled and none wrongly. Each of the 16 safeguards in Sakshi and Pramana was noticed when removed from
that run, and the two new ones in the gateway in runs of their own (seed 209). In two short runs (seeds 203 and 207)
the removal of "what Yukti found out later" broke R14 and not R13. The other gateway, Yukti and Anumati
removals were last run on the code before the lookup.

**1 January 2027, the versions prepared for release** (Yukti 0.9.0, Sakshi 0.5.0, Pramana 0.2.0, with Anumati 1f199d3
and the gateway of ea934b9). Seed 301 holds every rule: 11,693 calls, 8 kills or freezes. No code of the tools was
changed in this round. Two faults in the check itself were found and corrected:

- It crashed on a payment that was made twice, because the gateway then names a list of references. That only
  happens with a safeguard of Anumati removed, and nobody had removed those since the lookup was added.
- It wanted Pramana to name a question about a payment that a killed gateway never sent (seed 305). Such a
  question claims nothing, and since seed 206 Pramana rightly does not name it. The gateway asked again and found the payment.

All 33 safeguards were removed one at a time. In runs of 14 seconds (seed 303) three went unnoticed, because nothing
happened that only they catch; in runs of 30 seconds (seed 307) each was noticed. Use 30 seconds for removals.

**1 January 2027, the released versions, from fresh public copies** (Yukti v0.9.0, Sakshi v0.5.0, Pramana v0.2.0 and
Anumati 1f199d3). Seed 401 holds every rule: 17,163 calls, 11 kills or freezes.

With seed 403 one of the 33 removals went unnoticed in a run of 30 seconds: "a leak is a violation" in Yukti. 54 leaks
had left by the other gateway. Yukti's check for calls heard of late named 17, and for the other 37 R3 accepts a question
for a person, because the data came through a file or less than about a second before. The leak that only this safeguard
calls a violation had not happened. So the check had depended on luck here. Now every run stages that leak:
four agents read customer data at one gateway and send it at the other more than a second later, while the Yukti copy
of that other gateway is frozen. If one of those sends does not arrive, the run stops. With it the removal broke R3 in runs of
14 seconds with seeds 403, 405 and 406, and all 33 were noticed with seed 403 in runs of 30 seconds.

**1 January 2027, later, with Sakshi 0.5.1** (the other versions as above, all from fresh public copies). Sakshi 0.5.1 installs
Yukti 0.9.0; how it judges did not change. Seed 408, 45 seconds: every rule held, over 11,276 calls with 16 kills or
freezes. The removals were not repeated.
