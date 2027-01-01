# Limits

Reference stack, production-equivalent components, laboratory scale. Not production.

- **One machine.** Apart from the tests in `prodlab/`, every component runs on one host. Only Anumati's deciders and keepers have more than
  one copy, and they share that host. Results describe this machine only.
- **Laboratory retention.** The `gateway-logs` and `independent-logs` buckets use MinIO
  Object Lock in compliance mode with a 1-day default retention (`LAB_RETENTION`).
  Compliance mode is real: the smoke test shows that neither the log writer nor the root
  account can delete a version or clear its retention. Production retention would be
  years, not a day. Every smoke run adds one small object that stays for that day.
- **Keycloak runs in development mode** (`start-dev`, plain HTTP inside the stack
  network, host port bound to 127.0.0.1). Tokens are real RS256 tokens with a 5-minute
  lifetime, and the smoke test verifies their signatures against the realm's keys.
- **A stolen token is useless without the agent's key; a stolen secret is not.** Every token is tied to a key that the
  agent holds (RFC 9449), and each call proves it (ID-4). Whoever steals an agent's client secret, or the key with the
  token, is that agent until it is switched off. The proof names the address and the token, not the tool or its
  arguments. The traffic inside the stack is plain HTTP, so somebody in between could stop a call and use its proof
  once, within 30 s, for another call of the same agent.
- **Switching an agent off takes up to about 7 s** (ID-8 allows 8). Each worker asks Keycloak again every 5 s. While
  Keycloak does not answer, tokens known to be good go on for 30 s; then every call is refused.
- **A used proof is remembered by one pool.** A second pool that answers to the same address would take it once more.
- **Keycloak does not lock an agent's login after wrong secrets.** Its lock is for people's passwords (ID-2). A secret from
  `gen-env.sh` has 192 random bits. Ten failed logins for one agent or person in 5 minutes, or fifty in one realm, are an alarm
  (ID-1, ID-2). Slower guessing is not.
- **The admin can still be locked out by guessing, for up to 15 minutes.** The owner takes the lock off at once with
  `docker compose run --rm login-setup unlock` (ID-7). That login, `lab-owner`, is an admin too, and its secret lies in
  `.env` beside the admin's password: whoever reads that file has both. In real use it belongs somewhere else.
- **Calls over an agent's limit are in the log as a number, not one by one**: one line for each agent and worker every 10 s, in the
  locked log and at Yukti (ID-5). A worker that is killed outright loses its last 10 s of them; `/healthz` still
  counts them. Calls with a bad token are held only by the limit for each worker. Agents outside the principal map are spread over 4096
  shares by name, so two of them may have one together.
- **Revoked certificates are found in the CA's list, and somebody has to bring that list.** The gateway reads
  `GATEWAY_UPSTREAM_CRL` (CERT-1) and refuses every server once the list has run out. It does not fetch a list itself and does not
  ask the CA about one certificate (OCSP). Whoever can replace the file can put back an older list that has not run out.
  The lab's server makes its CA, certificate and list at each start, for 2 days.
- **Yukti authenticates ingest with static bearer tokens**, one per agent, forwarded by
  the collector. Yukti does not yet validate Keycloak tokens itself; in the planned
  design the gateway validates them. A span with no credential binds no agent and is
  held at GATE, which the smoke test checks.
- **Yukti must run in dataflow mode** for envelopes to be applied. In its default mode
  a registered envelope is accepted but not used to judge spans: the first smoke run
  allowed an egress outside the envelope until the stack set `YUKTI_MODE=dataflow`.
- **Postgres is provisioned, not yet used by Yukti.** Yukti writes its evidence to a
  hash-chained file on a volume. The database backend is a later Yukti milestone.
- **The closed loop needs Yukti 0.7.0 or later; the stack pins 0.9.0.** The stack
  configures Yukti as ADR-0002 describes: the gateway is a trusted relay, a DENY on its
  copy instructs it, and Yukti checks each instruction against the gateway's own log.
  Yukti finds later calls through the gateway's span copies, so a call the gateway did
  not copy to Yukti is not checked against an instruction.
- **A payment that reaches the decider more than 0.5 s late is refused, and its key is used up.** It happens when the
  deciders change or the machine stalls. Nothing is paid. On 1 January 2027 it left one of 15 bills unpaid in a full
  check, because the test's bill payer kept sending the used key. That run's decision log was not kept, so the cause
  was shown by freezing the deciders on purpose: the old test payer got stuck in the same way, the corrected one paid
  all 14 bills once, five of them after such a refusal.
- **Payments go to a simulated venue and a simulated bank.** Anumati's decider judges every payment and the tests
  kill and pause its parts, but no real bank, exchange or sandbox account is behind them.
  The venue executes every order it gets, twice if asked twice, so a double payment shows. The
  bank takes two transfers with one id as one, as real ones with such an id do.
- **The keys are files in Docker volumes.** The first start makes a key for the person, the
  revocation service, the bills desk and each notary, and each service gets only its own. But
  whoever controls this computer can read all of them. In real use the person's key is not on
  this machine at all. The gateway trusts its decider because of the network and a token; it
  checks the receipt's hash, not a signature. The traffic between them is plain HTTP inside
  the control network.
- **The notaries are not independent here.** Three of them sign what they see of the logs, and
  the outside audit finds a changed history. All three run on the computer of the person they
  should watch. They prove something about an operator only when other people run them.
- **Two deciders and three keepers on one machine.** They survive a killed process, not the
  loss of the machine. The permissions that the person signed are read when a decider starts;
  bills are read while it runs.
- **The lab's permissions run out after 7 days.** They are signed on the first start. After that
  every payment is denied until `ANUMATI_RUN` names a new run. The gateway remembers the last
  decision it saw, so give it a new `GATEWAY_RUN` as well.
  Services of another run cannot write into the new one: their tokens end in the run's name.
- **A tricked agent can still place bad orders within its limit.** The bills desk covers bank
  transfers: one permission for each bill. An order has no bill, so there an agent's grant names
  markets and amounts, not what the order is for. The desk does not tell a false bill from a
  true one.
- **Payments made before the protections were added are not carried over.** The new services
  keep their own logs and believe only the new keys. The old volume stays as it is.
- **An old copy of the decisions is found only by a gateway that remembers a newer one.** Each
  gateway keeps the last decision it saw. If all of them lose their disks as well, a decider
  put back from an old backup is not noticed.
- **An allowed payment that never left still uses up its part of the limit.** That happens
  when the gateway dies, or the venue is unreachable, after the decision. The audit lists them.
- **An agent that sends a new key after an unknown outcome can pay twice.** The gateway says
  the outcome is unknown and not to do that. The grant's caps still hold.
- **What became of a payment is looked up only where the tool table says how** (section 8g). It believes the
  venue's list: a venue that shows an order late, or closes idle connections later than the table allows for, could make
  `never_arrived` wrong. The gateway sends no credential with the question, so a real venue needs that added. A pool whose
  disk is lost does not ask by itself; an agent that sends the same key again still gets the answer.
  `never_arrived` does not give the grant its money back.
- **A call that was cut off is logged late, not at once.** The gateway writes each call down
  on its own disk before it leaves. If it is killed before it could log it, or the log store
  is away, it writes the log line and Yukti's copy when it is back, with the time the call
  left. The line says `forwarded` with no upstream status if the answer was not known. Until
  then the call is missing from both. A line that the store refuses while it takes others is tried
  again ever later; `/healthz` counts these (`unwritten`), and at 100 in one worker the gateway
  refuses calls (`GATEWAY_UNWRITTEN_MAX`). A gateway whose disk is lost never finishes them, and a
  power cut can lose the last moments. For payments, Anumati's receipts still name the orders.
- **The data flow check knows only what the tool table says.** `read_customer` is marked as
  returning customer data. A tool that returns such data without the mark is not noticed: the
  check does not read answers. In this stack `read_note` has no mark.
- **It judges what an agent has read, not what it writes.** An agent that read a customer
  record cannot send anything out for an hour, harmless text included. That is meant: nobody can
  tell from outside whether the text holds the data.
- **Nobody can release one held call in this stack.** Yukti accepts a person's signature for
  one call only if the person's key is set up (`YUKTI_APPROVERS_FILE`), and none is. A person
  can change what the agent may send (LEAK-8). The signed release has run in `prodlab/` only.
- **A gateway that lost its disk can let one leak out through a shared draft.** It learns from
  Yukti what each agent holds (LEAK-7), but not which draft holds what. An agent that then
  reads a draft with customer data in it can send until Yukti has seen the read. Tried on
  2026-12-29: the send right after the read went out, the one 3 seconds later was stopped,
  and Yukti put the first on a person's list. The same second exists between two gateway
  pools (section 8d of `docs/gateway-interface.md`).
- **One gateway pool, one clock.** `YUKTI_CLOCK_SKEW_SECONDS` is 0 here because every call
  gets its time on one computer. With gateways on several computers it has to be as large as
  their clocks may differ, and then an honest agent is held when two calls came that close
  together: Yukti cannot tell which was first and asks a person.
- **Copies waiting for Yukti live on the gateway's disk.** They survive a killed process.
  A power cut can lose the last moments; the gateway log still holds those calls.
- **Each call writes its own log object.** That is the agreed layout, and a load test
  showed most waiting calls waiting for the log store. Putting many lines in one object
  would change the layout that Yukti reads.
- **Refusals before any check are not logged.** A call refused because the log is
  unwritable, or because 64 calls are already in flight, gets HTTP 503 and leaves no log
  line; the gateway counts them in `/healthz`. Nothing was forwarded for them.
- **Instructions live per state directory.** From interface v0.3 an instruction stops
  blocking at its `expires_at`, or when the instruction credential lifts it
  (`POST /v1/enforcement/lifts`). An instruction with no `expires_at` that is never
  lifted blocks that principal and target until the gateway's state directory is
  replaced. Expired and lifted instructions stay in the file; nothing compacts it yet.
  Each test run uses a fresh one (`GATEWAY_RUN`); earlier ones stay in the volume.
- **Egress denial is by address, configured per deployment.** Loopback, link-local
  (cloud metadata), unspecified and multicast are always denied, plus the control-plane
  subnet named in compose. Private address ranges in general are not denied, because
  the lab's upstream lives in one; a real deployment would deny them too.
- **Load figure: about 295 to 404 forwarded calls per second on this laptop, and more
  gateway processes do not raise it while Yukti is in the path.** v0.2.2 benchmark,
  three runs at 1, 2 and 4 processes (6,000 calls per workload, 32 connections, every
  component on one Apple M2 under Docker Desktop with 8 CPUs and 8 GB), all in
  `results/2026-12-21-apple-m2-gateway-pool/` with its README. One process: 295 to 404
  forwarded calls per second (v0.2.1: 169 and 188). Two and four processes: 248 to 379.
  Every call was answered, forwarded calls equal upstream arrivals, and every call's
  own log object is in the locked bucket. A lab figure for this machine only, not a
  capacity claim; the spread between runs is wide, and a kind Kubernetes cluster
  running in the same Docker Desktop used 0.3 to 2 CPUs during them. The changelog's
  earlier 7,500 events/s did not reproduce and is not claimed.
- **Yukti's limit was its ledger size, not a cost per call (corrected 2026-12-21).** Each
  call waits for its span copy to Yukti, so the log line can say truthfully whether Yukti
  received it. The pool runs above (295 to 404 forwarded/s, Yukti at about one CPU) used
  the stack's own Yukti ledger, which reached 455 MB that day. On a fresh ledger Yukti
  0.6.5 kept up with a pool of 2 at 748 forwarded calls/s; on a copy of the 455 MB ledger
  it needed 1.36 GiB to start (killed at its 512 MiB limit), answered no copies in the
  first run after starting, then ran at about 520 calls/s. The fix, released in Yukti
  0.6.6 (signed tag v0.6.6, public commit c0a60f0), started on that ledger in 22 s using
  58 MiB and was not slowed by it (750 forwarded/s, measured on the same code before
  release). The stack now runs 0.6.6: on its own 455 MB ledger, under the 512 MiB limit,
  it was healthy 23 s after a restart at about 61 MiB.
  Runs: `results/2026-12-21-apple-m2-yukti-ledger-size/`. The next shared limit is the
  single MinIO, writing one locked object per call, at 1 to 2 CPUs.
- **The pool shares state through files on one host.** Workers share the instruction
  file and a counter file; a pool across hosts needs stage 2 of
  `docs/gateway-scale-design.md`. The kernel spreads connections over workers unevenly
  (one run: 563 to 2,061 calls per worker out of 6,000), and limits are per worker, so
  one worker can refuse while others have room. A call in flight on a worker that is
  killed is lost; the supervisor restarts the worker (POOL-1).
- **A block covers a host name, not the machine behind it.** Every spelling of the name is
  covered since gateway 0.3.1 (2026-12-25). In 0.3.0, still the published one, a full-width
  letter or an invisible character got past a block, and an empty or over-long label
  dropped the connection with no log line. A second name for the same server, or its IP
  address, is a different target: only the data flow list, which names what is allowed,
  stops those, and only where it is on. Yukti's envelopes name an international host in
  its ASCII form (`xn--bcher-kva.example`).
- A payment whose answer was lost is sent again only if its tool names how long the venue
  takes two payments with one id as one (`same_id_is_one_payment_s`). The simulated bank
  does. The venue does not, so there a person has to look.
- **Who asked is reported for most calls, and enforced for payments only where `GATEWAY_ASKED_FOR` names the agent**
  (sections 8f and 8h). Yukti holds any other call for a person after it has left. Where it is not set, a swapped payee that Anumati's permission allows is paid. Anumati refuses permissions that let an
  agent choose the payee unless it is started with `--allow-open-grants`.
- **A run belongs to one pool.** What an agent read through another pool is unknown here, so an honest call is held.
- **Text the user pastes counts as the user's words**, and so does "do not pay acct-7" for `pay` and `acct-7`.
- **The refusal reads a fixed list of sentences.** A clear request in other words waits for a person, and so does a payment
  to an account that the user named only through a record. A text that somebody else wrote, pasted alone with
  nothing around it, counts as the user's words.
- **Somebody who is fooled can still ask.** If a caller with a cloned voice makes the user write "pay acct-7 500", that is
  what the user asked for. The list of payees that a person signed is what then stands in the way.
- **A payment made with the bank's own key is named, not stopped.** In the stack the watcher does that within 15 seconds, and only at the
  bank. Nothing watches the venue's orders the same way.
- **The people in the stack are stand-ins.** The checks answer the alarms, call the supplier and confirm payments. Nobody's phone rings
  until `ANUMATI_TELL` and `ANUMATI_TELL_NEXT` name something that calls your people. An alarm that waits is told again until somebody answers it.
- **The daily test vouches for itself.** Whoever controls its service can report a rule as working when it is not. They cannot pay with it or keep an alarm
  of the watcher or the desk from the people (P21). It asks Anumati directly, so it does not test Yukti's rules or whether the gateway asks at all.
- **A stolen bank key goes past all of it.** Nothing here is asked. What helps is set at the bank, for payments sent by API as
  well: a list of payees, limits for a payment and a day, and a second person to release. ACH Positive Pay is
  about money that others draw from the account, not about payments out of it.
- **"Do what the note says" is held.** From outside it is the same as a planted instruction.
- The combined run (`prodlab/asked`) uses the real gateway, Yukti and Anumati as processes, with stand-ins for Keycloak, the
  log bucket and the services. It has not been run in the container stack. Yukti 0.9.0 there can judge it, but
  no envelope in the stack sets `origin_checked`, so that check is off.
