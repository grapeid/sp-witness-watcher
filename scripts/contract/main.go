// Command contract runs the contract test in contract/: the Identity Agent
// core's own witness client against this service's real router.
//
//	go run ./scripts/contract [go test flags]      # e.g. -race -count=20
//
// The core's client lives in identity-bot's identity-agent-core module, which
// is not published under a path a go.mod can require. So the test is built in
// a Go workspace written to a temporary directory, joining this module, the
// contract module and identity-agent-core checked out at exactly the commit
// this module's witnessproto pin names. Nothing in this repository's go.mod
// changes, and the client tested is the one the pin says this service speaks.
//
// IDENTITY_BOT_DIR names an identity-bot checkout to use instead of cloning
// one. It must be at the pinned commit with identity-agent-core unmodified, or
// the run stops: a test against any other client proves nothing about this one.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	witnessproto = "github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	identityBot  = "https://github.com/LF-Decentralized-Trust-labs/identity-bot.git"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "contract:", err)
		os.Exit(1)
	}
}

func run(testArgs []string) error {
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	commit, err := pinnedCommit(root)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "sww-contract-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	ib := os.Getenv("IDENTITY_BOT_DIR")
	if ib == "" {
		ib = filepath.Join(tmp, "identity-bot")
		fmt.Printf("contract: cloning identity-bot at %s\n", commit)
		if err := cmd("", "git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", identityBot, ib); err != nil {
			return err
		}
		if err := cmd(ib, "git", "checkout", "--quiet", commit); err != nil {
			return err
		}
	}
	// go.work lives in a temporary directory, so a relative path would be
	// read from there and not from where the command was run.
	if ib, err = filepath.Abs(ib); err != nil {
		return err
	}
	if err := atCommit(ib, commit); err != nil {
		return err
	}

	work := filepath.Join(tmp, "go.work")
	body := fmt.Sprintf("go 1.25.0\n\nuse (\n\t%q\n\t%q\n\t%q\n)\n",
		filepath.ToSlash(root), filepath.ToSlash(filepath.Join(root, "contract")),
		filepath.ToSlash(filepath.Join(ib, "identity-agent-core")))
	if err := os.WriteFile(work, []byte(body), 0o644); err != nil {
		return err
	}
	test := exec.Command("go", append([]string{"test"}, append(testArgs, "./...")...)...)
	test.Dir = filepath.Join(root, "contract")
	test.Env = append(os.Environ(), "GOWORK="+work, "GOFLAGS=")
	test.Stdout, test.Stderr = os.Stdout, os.Stderr
	fmt.Printf("contract: identity-agent-core at %s\n", commit)
	return test.Run()
}

// moduleRoot is this repository's module directory.
func moduleRoot() (string, error) {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", err
	}
	mod := strings.TrimSpace(string(out))
	if mod == "" || mod == os.DevNull {
		return "", fmt.Errorf("run this from inside the repository")
	}
	return filepath.Dir(mod), nil
}

// pinnedCommit is the identity-bot commit this module's witnessproto
// requirement names: the revision of its pseudo-version.
func pinnedCommit(root string) (string, error) {
	c := exec.Command("go", "list", "-m", "-json", witnessproto)
	c.Dir = root
	c.Env = append(os.Environ(), "GOWORK=off")
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("reading the witnessproto pin: %w", err)
	}
	var m struct{ Version string }
	if err := json.Unmarshal(out, &m); err != nil {
		return "", err
	}
	i := strings.LastIndex(m.Version, "-")
	if i < 0 || len(m.Version)-i-1 != 12 {
		return "", fmt.Errorf("witnessproto is pinned at %q, which names no commit", m.Version)
	}
	return m.Version[i+1:], nil
}

// atCommit refuses a checkout that is not at commit, or whose
// identity-agent-core has been changed.
func atCommit(dir, commit string) error {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("%s is not a git checkout: %w", dir, err)
	}
	if head := strings.TrimSpace(string(out)); !strings.HasPrefix(head, commit) {
		return fmt.Errorf("%s is at %s, not the pinned %s", dir, head, commit)
	}
	out, err = exec.Command("git", "-C", dir, "status", "--porcelain", "--", "identity-agent-core").Output()
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		return fmt.Errorf("%s has changes in identity-agent-core; the test would not be of the pinned client", dir)
	}
	return nil
}

func cmd(dir, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}
