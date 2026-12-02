// The contract test between this witness and the Identity Agent core's client.
//
// It is its own module because it imports the core's witness package, whose
// module (identity-agent-core) is not published under a path a go.mod can
// require. It is built only inside the workspace scripts/contract writes, which
// points at identity-bot checked out at exactly the commit this service's
// witnessproto pin names. See README.md here.
module github.com/grapeid/sp-witness-watcher/contract

go 1.25.0
