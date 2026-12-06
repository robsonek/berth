//go:build !integration

package ssh

import (
	"testing"

	xssh "golang.org/x/crypto/ssh"
)

// TestClientNegotiatesHybridPostQuantumKex pins berth's SSH key exchange.
// clientConfig leaves KeyExchanges to x/crypto, whose default list starts
// with the hybrid ML-KEM mlkem768x25519-sha256 — which OpenSSH 10 (Debian 13)
// offers too. Pinning a KeyExchanges list without it, or an x/crypto that
// dropped it from the defaults, would quietly fall back to a classical key
// exchange: a recorded provisioning session (it carries secrets on stdin)
// could then be decrypted later by a quantum computer.
func TestClientNegotiatesHybridPostQuantumKex(t *testing.T) {
	srv := startTestServer(t, completeExec("", 0), false)
	cfg := clientConfig("berth", nil, HostKeyPolicy{Pinned: Fingerprint(srv.hostKey)})
	if cfg.KeyExchanges != nil {
		t.Fatalf("clientConfig pins KeyExchanges %v; leave them to x/crypto, whose defaults lead with %s", cfg.KeyExchanges, xssh.KeyExchangeMLKEM768X25519)
	}
	conn, err := xssh.Dial("tcp", srv.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	meta, ok := conn.Conn.(xssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("the client connection does not report its negotiated algorithms")
	}
	if got := meta.Algorithms().KeyExchange; got != xssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("negotiated key exchange = %q, want the hybrid post-quantum %q", got, xssh.KeyExchangeMLKEM768X25519)
	}
}
