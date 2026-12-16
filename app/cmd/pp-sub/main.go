// pp-sub converts exitctl JSON into an encrypted, static HTTPS object.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vless-bridge/internal/client"
	"vless-bridge/internal/subscription"
)

type state struct {
	Source, Account, UUID string
	Revision              int64
	Digest                [32]byte
}

var invalid = errors.New("check state, user, VLESS data and output directory")

func selectLink(data []byte, user string) (string, error) {
	var rows []struct {
		Name, Link string
		Disabled   any
	}
	if user == "@exit" {
		var row struct{ Link string }
		if json.Unmarshal(data, &row) == nil && row.Link != "" {
			return row.Link, nil
		}
	} else if json.Unmarshal(data, &rows) == nil {
		var link string
		for _, row := range rows {
			if row.Name == user && (row.Disabled == nil || row.Disabled == false || row.Disabled == "") {
				if link != "" {
					return "", invalid
				}
				link = row.Link
			}
		}
		if link != "" {
			return link, nil
		}
	}
	return "", invalid
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return invalid
	}
	if err = os.Chmod(f.Name(), mode); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func publish(file, dir, base, user string, rotate, show, revoke bool) error {
	if file == "" || dir == "" || user == "" {
		return invalid
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	private, err := filepath.EvalSymlinks(filepath.Dir(file))
	if err != nil {
		return err
	}
	root, _ = filepath.Abs(root)
	private, _ = filepath.Abs(private)
	rel, err := filepath.Rel(root, private)
	if err != nil || filepath.IsLocal(rel) {
		return invalid
	}
	var st state
	data, err := os.ReadFile(file)
	first := os.IsNotExist(err)
	if first {
		if revoke || base == "" {
			return invalid
		}
		st.Account = user
		st.Source, err = subscription.New(base)
		if err != nil {
			return err
		}
	} else if err != nil || json.Unmarshal(data, &st) != nil || st.Account != user || st.Source == "" {
		return invalid
	}
	endpoint, _, ok := strings.Cut(st.Source, "#pp1=")
	name := filepath.Base(endpoint)
	if !ok || !strings.HasSuffix(name, ".pp") {
		return invalid
	}
	dest := filepath.Join(dir, name)
	if revoke {
		if err = os.Remove(dest); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Remove(file)
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	if err != nil {
		return err
	}
	link, err := selectLink(input, user)
	if err != nil {
		return err
	}
	parsed, err := client.ParseLink(link)
	if err != nil || (!first && parsed.UUID != st.UUID && !rotate) {
		return invalid
	}
	digest := sha256.Sum256([]byte(link))
	if digest != st.Digest {
		st.Revision = max(st.Revision+1, time.Now().UnixMilli())
		st.Digest = digest
	}
	st.UUID = parsed.UUID
	blob, err := (subscription.Profile{Source: st.Source, Link: link, Revision: st.Revision}).Seal()
	if err != nil {
		return err
	}
	data, err = json.Marshal(st)
	if err != nil {
		return err
	}
	if err = atomicWrite(file, data, 0600); err != nil {
		return err
	}
	if err = atomicWrite(dest, blob, 0644); err != nil {
		return err
	}
	if show {
		fmt.Println(st.Source)
	}
	return nil
}

func fetchProfile(in io.Reader, out io.Writer) error {
	var previous subscription.Profile
	if err := json.NewDecoder(io.LimitReader(in, 16384)).Decode(&previous); err != nil {
		return invalid
	}
	next, err := previous.Fetch()
	if err != nil {
		return invalid
	}
	return json.NewEncoder(out).Encode(next)
}

func main() {
	// A bridge keeps the last authenticated revision in its root-only state.
	// Never pass a subscription URL in argv or include it in diagnostics.
	if len(os.Args) == 2 && os.Args[1] == "fetch" {
		if fetchProfile(os.Stdin, os.Stdout) == nil {
			return
		}
		fmt.Fprintln(os.Stderr, "PP1 fetch failed")
		os.Exit(1)
	}
	if len(os.Args) == 4 && os.Args[1] == "serve" {
		if err := serve(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	file := flag.String("state", "", "private state per account")
	dir := flag.String("out", "", "public HTTPS directory")
	base := flag.String("base", "", "HTTPS directory URL on first publication")
	user := flag.String("user", "", "exact username or @exit")
	rotate := flag.Bool("rotate-uuid", false, "authorize replacement of this account UUID")
	show := flag.Bool("show", false, "print secret subscription URL")
	revoke := flag.Bool("revoke", false, "remove publication and its private state")
	flag.Parse()
	if err := publish(*file, *dir, *base, *user, *rotate, *show, *revoke); err != nil {
		fmt.Fprintln(os.Stderr, "Publication failed:", err)
		os.Exit(1)
	}
}
