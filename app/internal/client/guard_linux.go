package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
)

// All shell code is constant. The only parameters are a parsed IPv4 and uint16.
// The helper owns its private table until the desktop closes the control pipe.
const guardScript = `
set -eu
nft=/usr/sbin/nft
table=pereprava_$$
"$nft" -f - <<EOF
create table inet $table
add chain inet $table output { type filter hook output priority -50; policy drop; }
add rule inet $table output oifname "lo" accept
add rule inet $table output meta nfproto ipv4 oifname "pereprava0" accept
add rule inet $table output ip daddr $1 tcp dport $2 accept
add rule inet $table output meta nfproto ipv4 udp sport 68 udp dport 67 accept
EOF
trap '"$nft" delete table inet "$table"' EXIT
echo ready
read -r _ || :
`

type linuxGuard struct {
	pipe   io.WriteCloser
	cmd    *exec.Cmd
	stderr bytes.Buffer
}

func (g *linuxGuard) Bind() error { return nil }
func (g *linuxGuard) Close() error {
	g.pipe.Close()
	if err := g.cmd.Wait(); err != nil {
		return fmt.Errorf("%w: %s", err, g.stderr.String())
	}
	return nil
}

func OpenGuard(ep netip.AddrPort) (Guard, error) {
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		return nil, errors.New("для Kill Switch установите nftables")
	}
	args := []string{"/bin/sh", "-c", guardScript, "pereprava", ep.Addr().String(), fmt.Sprint(ep.Port())}
	if !IsAdmin() {
		args = append([]string{"/usr/bin/pkexec"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	g := &linuxGuard{cmd: cmd}
	cmd.Stderr = &g.stderr
	reader, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	g.pipe, err = cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	if line, err := bufio.NewReader(reader).ReadString('\n'); err != nil || line != "ready\n" {
		return nil, fmt.Errorf("nftables не подтвердил блокировку: %v", g.Close())
	}
	return g, nil
}
