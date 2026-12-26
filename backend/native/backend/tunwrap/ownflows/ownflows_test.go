package ownflows

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func addrPort(a net.Addr) netip.AddrPort { return netip.MustParseAddrPort(a.String()) }

func TestUDPFlow(t *testing.T) {
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dst := addrPort(srv.LocalAddr())

	o := New()
	c, err := o.Wrap(nil)(context.Background(), "udp", dst.String())
	if err != nil {
		t.Fatal(err)
	}
	port := addrPort(c.LocalAddr()).Port()

	if !o.Owns(protoUDP, port, dst) {
		t.Error("own flow not recognised")
	}
	if o.Owns(protoUDP, port+1, dst) {
		t.Error("another source port to the same server was let through")
	}
	if o.Owns(protoTCP, port, dst) {
		t.Error("same ports over tcp were let through")
	}

	c.Close()
	if o.Owns(protoUDP, port, dst) {
		t.Error("flow still exempt after close")
	}
}

func TestTCPDialWindow(t *testing.T) {
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dst := addrPort(srv.Addr())

	o := New()
	duringDial := false
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		duringDial = o.Owns(protoTCP, 1, dst)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c, err := o.Wrap(dial)(context.Background(), "tcp", dst.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if !duringDial {
		t.Error("tcp syn not let through while dialing")
	}
	if o.Owns(protoTCP, 1, dst) {
		t.Error("destination still open after the dial returned")
	}
	if !o.Owns(protoTCP, addrPort(c.LocalAddr()).Port(), dst) {
		t.Error("established tcp flow not recognised")
	}
}

func TestNil(t *testing.T) {
	var o *Flows
	if o.Owns(protoUDP, 1, netip.MustParseAddrPort("10.0.0.1:53")) {
		t.Error("nil Flows owns a packet")
	}
}

// A wrapped UDP connection must still be framed as a datagram by the DNS
// library, and a wrapped TCP one as a stream.
func TestDNSFraming(t *testing.T) {
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	o := New()
	c, err := o.Wrap(nil)(context.Background(), "udp", srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if err := (&dns.Conn{Conn: c}).WriteMsg(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := new(dns.Msg)
	if err := got.Unpack(buf[:n]); err != nil || len(got.Question) != 1 || got.Question[0].Name != "example.com." {
		t.Fatalf("udp query not sent as a bare datagram: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tc, err := o.Wrap(nil)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if _, ok := tc.(net.PacketConn); ok {
		t.Error("tcp connection presented as a packet connection")
	}
}
