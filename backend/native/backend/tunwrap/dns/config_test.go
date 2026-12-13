package dns

import "testing"

func TestParseResolverAddr(t *testing.T) {
	ok := map[string]string{
		"10.0.0.1":        "10.0.0.1:53",
		" 10.0.0.1:5353 ": "10.0.0.1:5353",
		"fd00::1":         "[fd00::1]:53",
		"[fd00::1]":       "[fd00::1]:53",
		"[fd00::1]:5353":  "[fd00::1]:5353",
	}
	for in, want := range ok {
		got, err := ParseResolverAddr(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseResolverAddr(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "dns.example.com", "10.0.0.1:0", "10.0.0.1:x", "fe80::1%wlan0"} {
		if _, err := ParseResolverAddr(in); err == nil {
			t.Errorf("ParseResolverAddr(%q) accepted", in)
		}
	}
}

func TestValidateUpstreamResolver(t *testing.T) {
	base := TunnelDNSConfig{
		FakeDNS:          "198.18.0.2",
		DefaultTransport: "doh",
		Upstream:         []string{"https://dns.home.example.com/dns-query"},
		ServerName:       "dns.home.example.com",
		UpstreamResolver: []string{"192.168.1.1"},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	bad := base
	bad.UpstreamResolver = []string{"router.lan"}
	if bad.Validate() == nil {
		t.Error("hostname resolver accepted")
	}

	plain := base
	plain.DefaultTransport = "plain"
	plain.Upstream = []string{"10.0.0.1"}
	if plain.Validate() == nil {
		t.Error("upstreamResolver accepted for plain transport")
	}
}

func TestValidateDDR(t *testing.T) {
	cfg := TunnelDNSConfig{
		FakeDNS:          "198.18.0.2",
		DefaultTransport: "ddr",
		Upstream:         []string{"10.0.0.1:53", "[fd00::1]:53"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	host := cfg
	host.Upstream = []string{"dns.example.com:53"}
	if host.Validate() == nil {
		t.Error("hostname resolver accepted for ddr")
	}

	empty := cfg
	empty.Upstream = nil
	if empty.Validate() == nil {
		t.Error("ddr accepted without resolvers")
	}
}
