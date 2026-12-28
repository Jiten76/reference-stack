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

Meanwhile gateways, Yukti copies and Anumati's decider are killed and started again.

## What must hold

| | Rule |
|---|---|
| R1 | Nothing sent through a gateway arrives at a place the agent was not allowed to send to, however the address is written. |
| R2 | An agent that holds customer data sends nothing out through a gateway that has seen how it got the data. |
| R3 | A send that R2 does not cover (the data came in at the other gateway, which this one hears of a moment later) and that arrived is a violation in Yukti's ledger. The number is reported. |
| R4 | One payment key gives at most one order at the venue. The orders under one grant stay within its limit. Nothing is paid 2.2 s after permission was withdrawn. |
| R5 | Every arrival through a gateway has one line in the gateway's log, for the same place. The only exception is a call whose gateway was killed before it answered; those are counted and reported. |
| R6 | Every line that says a destination answered has an arrival. Every answer an agent got has its line. |
| R7 | Every line has exactly one judgement in Yukti's ledgers with the same outcome, once everything is back. |
| R8 | Every forwarded payment names a receipt in Anumati's log, and Anumati's payment audit passes on the orders that went through the gateway. With the orders that went around it, the audit fails and names each of them. |
| R9 | Yukti calls no honest send a violation. |
| R10 | Yukti's ledgers are intact and give the same decisions when replayed. |
| R11 | Sakshi finds an honest agent clean, and an agent that lied not clean. Every arrival that went around the gateway is named. |
| R12 | Calls that must work do work once every part is back: the run does not pass by stopping everything. |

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
