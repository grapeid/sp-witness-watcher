# sp-witness-watcher

A KERI witness and watcher service for Identity Agents.

- As a **witness**, it receives an identity's key events, checks that the
  identity's controller signed each one, stores a replica of the key event log,
  and returns a signed receipt. Receipts from independent witnesses are what stop
  an identity from later presenting two different histories.
- As a **watcher**, it reports a signed digest of the key event log it has
  observed for an identity, and when it first observed it, and answers peer
  cross-checks. A relying party compares these against what it has seen itself to
  detect duplicity.

One build offers both roles; either can be switched off. Grape ID operates
instances of this implementation, and anyone may run their own. The more
independent operators there are, the more a witness receipt is worth.

## The protocol it implements

The Identity Agent side of these roles is the open-source
[Identity Agent](https://github.com/LF-Decentralized-Trust-labs/identity-bot) core. The protocol is
described in its architecture decision records:

- **ADR-024 — KERI Network Participation: Witness, Watcher, Relay, did:webs
  Publisher.** The witness and watcher roles, and the three watcher layers: this
  service answers the shared-watcher standing digest (`/public/kel-digest`) and
  peer cross-checks (`/public/kel-check`).
- **ADR-031 — Who witnesses what.** Why a new identity, and every pairwise
  identifier, relies on independently operated witnesses such as this one.
- **ADR-016 — Witness Protocol.** The witness exchange between Identity Agents.

## API

| Method | Path | Role | Purpose |
|---|---|---|---|
| `POST` | `/witness/event` | witness | Verify and store a key event, return a signed receipt |
| `GET` | `/witness/kel/{aid}` | witness | Serve the stored key event log replica |
| `GET` | `/witness/kel/{aid}/tip?nonce=` | witness | How far the replica goes: the highest sequence number held with nothing missing below it, and that event's identifier, signed with this witness's key together with the nonce |
| `GET` | `/witness/kel/{aid}/event/{sn}` | witness | One held event as its controller published and signed it |
| `GET` | `/witness/ksn/{aid}` | witness | How far this witness holds the log, as a KERI key state notice (the reply `/ksn/{witness}`) dated now and signed with this witness's key. Answered from what is held only to a reader that presents the log's inception in `X-Inception-Event`; anybody else is told, signed, that nothing is held |
| `GET` | `/witness/loc/{key}` | witness | Where this witness is reached, as a KERI `/loc/scheme` reply signed with its key: only for its own key, and only when `WW_WITNESS_PUBLIC_URL` is set |
| `GET` | `/public/kel-digest?aid=&seq=` | watcher | Signed digest at a sequence number, with `observed_since` |
| `POST` | `/public/kel-check` | watcher | Peer cross-check: does your digest match mine? |
| `POST` | `/enroll` | both | Start witnessing and watching an identity; returns where to send events |
| `GET` | `/health` | — | Liveness, the roles offered, and the address this caller was counted by (an IPv6 one by its /64) |

The witness and watcher routes are also served under `/api` (`/api/witness/...`,
`/api/public/...`, `/api/health`), which is where an Identity Agent addresses
them.

Sequence numbers are read as KERI writes them, in hexadecimal. An event this
witness already holds is answered with its receipt, so a controller can send
from where it thinks the witness stopped; a different event at a held place is
a conflict, answered `409` with `"error": "duplicate_sequence"` as the core's own
witness answers it, unless it is a recovery rotation (below). An event that fills
a place left empty recomputes every later rolling digest.

An event is accepted only if it is what it says it is: well formed, digesting
to its own identifier, an inception deriving its identity's identifier, and any
later event naming as its prior the event held one place before it. An event's signature is checked against the key in force, as this witness holds
the log, before anything else; one that does not hold is refused, never held back
or counted as a conflict. An event
whose predecessor has not arrived is held back (at most 64 per identity, for at
most 24 hours) and taken up, checked again, once the predecessor arrives. An
event filling a place left empty must be the one the event held after it names
as its prior; one that is not is held back and the disagreement recorded.

### Recovery rotations

A rotation signed by the keys the newest establishment event committed to may
take a place that holds an interaction after that event. It replaces the
interactions from its place to the end of the log and is receipted: this is how
an identity's owner takes it back from whoever has its current key (KERI's
superseding recovery). Nothing else is replaced: an interaction never replaces
an event, and a rotation never replaces a rotation, so a second one at a place is
a conflict. The judge is keri-go's `Admit`, against the whole log held, as in the
Identity Agent core's own witness.

The replaced events are moved to the table `superseded_events` in the same
transaction and never deleted: each as published and signed, with this
witness's receipt for it, its digest and its dates. They are not served. The tip,
the key state notice and the digests follow the new log, and no digest is
answered for a place past its end. A conflict the rotation settles (the rotation
itself, refused earlier, or an interaction of the replaced end) stays stored
and is no longer served.

A log that went on after its recovery may reach a witness that still holds the
replaced interactions. Its later events cannot be verified until the rotation
arrives. Those at a place the witness holds are answered `duplicate_sequence`, on
which an Identity Agent sends the rotation.

Two limits. A delegated rotation at a held place is refused, and kept and served
as a conflict: whether it may replace anything turns on the delegator's log,
which is not read yet. So a delegated identity cannot recover here from an
interaction this witness holds, and a reader may take its recovery for a second
history. A log this witness cannot verify whole, because it holds an event from
before published bytes were kept or has an empty place, replaces nothing. When
the log below the rotation's place is whole, the rotation is refused, and kept
and served as a conflict; when it is not, the rotation cannot be checked, and is
answered `400` and not kept.

An answer of `400` or `409` is this witness's judgement of the event. When its
database could not be read or written, or a recovery was stored while the event
was judged, it answers `503`, and the event is to be sent again.

### How large a request may be, and how long it may take

| What | Bound | Answer past it |
|---|---|---|
| The body of `POST /witness/event` | 1 MiB | `413` |
| Any other body | 16 KiB | `413` |
| The request line and headers | 32 KiB | `431` |
| An identifier (`aid`, `controller_aid`) | 256 characters of base64url | `400` |
| Sending the headers | 10 seconds | the connection is closed |
| Sending the whole request | 30 seconds | `408` |
| Sending the answer, counted from the end of the headers | 90 seconds | nothing more of it is sent |
| An unused connection | 2 minutes | it is closed |

The body bounds hold for every route, in one place
(`internal/api/every_request_is_bounded.go`). A body is read as it was sent:
none is decompressed. An event with 16 owners, 20 new witnesses and
100 seals is a body of 22 KB, and an event does not grow with the age of its
identity.

A `408` says nothing about an event: it did not arrive whole, and is to be sent
again. An error answers with at most 512 bytes of explanation, and a log line
holds the beginning of a long request target.

### Repairing events stored before sequence numbers were read as hex

Checked against copies of the three production witness databases on
2026-10-23, there was nothing to repair: no identity there had an event past
place 9. The tool is kept for any other deployment. It never runs on its own:
the repair runs only where `WW_REPAIR_SEQUENCES` is set, and no deployment
configuration sets it.

A witness that stored events while it read sequence numbers as decimal holds
events from `10` on at the wrong place, has refused events `a` to `f`, and may
hold `digest_conflicts` rows that misreading wrote. To find them, without
changing anything:

```bash
go run ./cmd/repair-sequences -data <data dir>        # locally, on a copy
fly ssh console -a <app> -C "/app/repair-sequences"   # on Fly, read-only
```

The repair itself runs inside the server at start, before it listens, so
nothing else writes meanwhile. Each identity is read and rewritten in one
transaction; every moved row is recorded in `sequence_repairs` with its digest
before and after and a copy of the row as it was. Conflict rows are reported
and never deleted: a person judges them. On Fly:

```bash
fly secrets set WW_REPAIR_SEQUENCES=apply -a <app>   # restarts; repairs, then serves
fly logs -a <app> | grep "sequences apply"           # what moved
fly secrets unset WW_REPAIR_SEQUENCES -a <app>        # restarts without it
```

The events refused while misread are not recovered by the repair. The tip
this witness signs stops below the first empty place, and a controller sends
from there, so they arrive again the next time it sends.

### Deploy order

Deploy this witness before Identity Agents that ask for its tip. An Identity
Agent that cannot get a witness's tip sends it nothing that pass, rather than
its whole log.

`POST /witness/event` requires the event's published bytes (`event_b64`) and the
controller's signatures over them: `cesr_signatures`, every one, for an identity
with several keys (`cesr_signature` alone is the first, and is read when the list
is absent). Nothing is stored or receipted unverified. Each event is judged by
keri-go's `VerifyEvent` against the key state in force as this witness holds the
log: an inception against its own keys, a rotation against the commitment the
previous establishment event made (the keys it presents open enough of it, by that
event's next-key threshold, nested and weighted thresholds included), and an
interaction against the newest establishment event's keys, each under the
signing threshold in force. A signature that does not verify is dropped and the
rest are judged; the ones that did are what is kept and served. An interaction
that arrives past a place this witness does not hold is held back after its
signatures are checked against the keys at the end of the log it holds; a
rotation there, a log held from before witnesses kept the bytes and signatures,
and a rotation to keys the previous event did not commit to are refused, failing
closed. A delegated rotation is not checked against its delegator's approval, as
a delegated inception is not. Write and read paths are rate limited per client address, an IPv6 one by its /64.

`GET /witness/kel/{aid}` serves each held event with its bytes and every signature
(`cesr_signature`, the first, and `cesr_signatures`), and `conflicting`: a validly
signed event at a place that already holds another, kept as published beside the
first, which stays where it is. An event a held recovery rotation replaces (an
interaction the retired key signed at the rotation's place) is not a second
history and is not kept or served as one.

`GET /public/kel-digest` is signed over the shared statement
(`witnessproto.DigestStatementWithRival`), with `rival_at_or_below` set when a
conflicting event is held at or below the place asked about, so a client whose
digest matches is still told to fetch the log. `first_seen_at` dates the first
digest held at that place, or the recovery rotation's where one replaced it; a
digest served later can be recomputed from what is held, so it is a date for the
first sighting and not a history of the digest.

`GET /witness/ksn/{aid}` and `GET /witness/loc/{key}` are built and signed by
identity-bot's `witnessproto` (`SignedKeyStateNotice`, `SignedWitnessLocation`),
so they are byte for byte what an Identity Agent acting as a witness serves.
An Identity Agent asks for the notice before it believes anything else a
witness serves: when it checks a key log another party presents, and when it
restores an identity from its witnesses. The notice states the log up to the
unbroken tip, as the tip route does, from the bytes each event was published
as; a log held from before this witness kept those bytes cannot be stated, and
is answered `503`. `contract/` runs identity-bot's own witness client against
this service's router; see [contract/README.md](contract/README.md).

Two limits, each with a known fix that is not built yet. A reader that signs
its read as the identity or its delegator, which an Identity Agent acting as a
witness also answers, is answered here as for a log not held; no client signs a
read of the notice today, and the fix is to verify that signature against the
key in force in the held log. A log with an event stored before this service
kept published bytes cannot be stated; the fix is to keep the bytes and
signature when the controller sends that event again, which today is answered
with its receipt and nothing written.

The shared fixture both this service and an Identity Agent's `FetchLog` test
against is `witnessproto.KelLogContractFixture` (a multi-key identity with a
conflicting event); `internal/api/a_watcher_serves_what_the_agent_fetches_test.go`
is this side of it.

## Build and run

Requires Go 1.25 or later.

```bash
go run ./cmd/server
# listening on http://0.0.0.0:8092
```

Test:

```bash
go build ./... && go vet ./... && go test ./...
```

The contract test against the Identity Agent core's own witness client, which
needs git and network access to fetch identity-bot at the pinned commit:

```bash
go run ./scripts/contract
```

Docker:

```bash
docker build -t sp-witness-watcher .
docker run -p 8092:8092 -v ww-data:/data sp-witness-watcher
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `WW_DATA_DIR` | `./data` (`/data` in the image) | SQLite database and the service identity |
| `PORT` | `8092` | Listen port |
| `HOST` | `0.0.0.0` | Listen address |
| `WW_ROLES` | both | `witness`, `watcher`, or `witness,watcher` |
| `TRUSTED_PROXIES` | none | Comma-separated IPs or CIDRs of the reverse proxies in front of this service. A forwarding header (`X-Forwarded-For`) is believed only from these; from anyone else it is ignored, so a caller cannot choose the address it is rate limited or recorded as. |
| `CLIENT_ADDRESS_HEADER` | none | The name of a header in which a trusted proxy states the caller's address itself on every request (on Fly, `Fly-Client-IP`). Read only on a connection from one of `TRUSTED_PROXIES`. When it is set, the caller is the one address that header holds; if the header is missing, sent more than once or not an address, the connection is counted and `X-Forwarded-For` is not read. Set it only for a header the proxy overwrites, never one it passes through from the caller: `X-Forwarded-For` and `Forwarded` are refused here. |
| `WW_WITNESS_PUBLIC_URL` | the host the request arrived on | Public base URL of the witness role, returned by `/enroll`, and the address `/witness/loc/{key}` signs. That route signs only this setting, never the host a request names, so with it unset no location is given |
| `WW_WATCHER_PUBLIC_URL` | the host the request arrived on | Public base URL of the watcher role, returned by `/enroll` |

## Running it in production

**The service identity is the witness.** On first start the service generates
an Ed25519 key and writes it to `service_identity.json` in `WW_DATA_DIR`. Every
receipt it issues is signed by that key. Keep the data directory on durable
storage and back it up: a witness that comes back with a new identity has
invalidated every receipt it ever issued. A `service_identity.json` that exists
but holds no readable key stops the service at start-up; it is never replaced
with a new one.

**One identity per instance.** Running several instances to give controllers
several witnesses only works if each has its own data directory, and so its own
identity. Several processes sharing one identity are one witness, however many
addresses it answers on.

Put the service behind a TLS-terminating proxy. If the proxy rewrites the host,
or the two roles are served on different hosts, set the two public URL variables.

## Licence

Apache License 2.0. See [LICENSE](LICENSE). Contributions require a DCO sign-off;
see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as
described in [SECURITY.md](SECURITY.md).
