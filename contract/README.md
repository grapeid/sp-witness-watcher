# Contract test

Runs the Identity Agent core's own witness client (`identity-agent-core/witness`
in [identity-bot](https://github.com/LF-Decentralized-Trust-labs/identity-bot):
`ReadWitnessCopies`, `Corroborate`, `FetchKeyState`, `LocateWitness`) against this
service's real router over HTTP. Nothing is faked on either side, so a route the
core asks for and this service does not serve, or an answer it does not
believe, fails here.

```bash
go run ./scripts/contract                    # clones identity-bot at the pinned commit
go run ./scripts/contract -race -count=20    # any go test flags pass through
IDENTITY_BOT_DIR=../identity-bot go run ./scripts/contract   # use a checkout you have
```

The core's module is named `identity-agent-core`, which no `go.mod` can require
from outside identity-bot. So this is a module of its own, built only inside a
Go workspace that `scripts/contract` writes to a temporary directory. The
workspace joins this repository's module, this one, and identity-agent-core at
exactly the identity-bot commit the `witnessproto` requirement in `go.mod`
names. A checkout given with `IDENTITY_BOT_DIR` that is at another commit, or
whose identity-agent-core is changed, is refused. The repository's own
`go.mod` gains no requirement or replacement, and `go test ./...` at the root
does not build this module.

Moving the `witnessproto` pin moves the client this runs against, so run it
after every pin change.
