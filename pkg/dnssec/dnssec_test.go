package dnssec

import (
	"crypto"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type zone struct {
	name string
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newZone(t *testing.T, name string) *zone {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     dns.ZONE | dns.SEP,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := key.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	return &zone{name: name, key: key, priv: priv.(crypto.Signer)}
}

type question struct {
	name  string
	qtype uint16
}

// world is a signed hierarchy . -> com. -> example.com., served by an in-memory resolver
type world struct {
	t                    *testing.T
	root, com, example   *zone
	answers              map[question][]dns.RR
	now                  time.Time
	inception, expiresAt time.Time
}

func newWorld(t *testing.T) *world {
	now := time.Now()
	w := &world{
		t:         t,
		root:      newZone(t, "."),
		com:       newZone(t, "com."),
		example:   newZone(t, "example.com."),
		answers:   map[question][]dns.RR{},
		now:       now,
		inception: now.Add(-time.Hour),
		expiresAt: now.Add(time.Hour),
	}

	w.set(w.root, w.root.key)
	w.set(w.root, w.com.key.ToDS(dns.SHA256))
	w.set(w.com, w.com.key)
	w.set(w.com, w.example.key.ToDS(dns.SHA256))
	w.set(w.example, w.example.key)
	w.set(w.example, rr(t, "example.com. 300 IN A 192.0.2.1"))
	w.set(w.example, rr(t, "www.example.com. 300 IN CNAME alias.example.com."))
	w.set(w.example, rr(t, "alias.example.com. 300 IN CNAME example.com."))
	w.set(w.example, rr(t, "example.com. 300 IN SSHFP 4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	w.set(w.example, rr(t, "ptr.example.com. 300 IN PTR example.com."))
	w.set(w.example, rr(t, "loop1.example.com. 300 IN CNAME loop2.example.com."))
	w.set(w.example, rr(t, "loop2.example.com. 300 IN CNAME loop1.example.com."))

	return w
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (w *world) sign(signer *zone, rrset []dns.RR) *dns.RRSIG {
	sig := &dns.RRSIG{
		KeyTag:     signer.key.KeyTag(),
		SignerName: signer.name,
		Algorithm:  signer.key.Algorithm,
		Inception:  uint32(w.inception.Unix()),
		Expiration: uint32(w.expiresAt.Unix()),
	}
	if err := sig.Sign(signer.priv, rrset); err != nil {
		w.t.Fatal(err)
	}
	return sig
}

// set serves rrset, signed by signer, replacing any existing answer for its owner and type
func (w *world) set(signer *zone, rrset ...dns.RR) {
	h := rrset[0].Header()
	w.answers[question{h.Name, h.Rrtype}] = append(rrset, w.sign(signer, rrset))
}

func (w *world) exchange(m *dns.Msg) (*dns.Msg, error) {
	if opt := m.IsEdns0(); !m.CheckingDisabled || opt == nil || !opt.Do() {
		return nil, errors.New("query must set CD and DO")
	}
	q := m.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(m)
	if ans, ok := w.answers[question{q.Name, q.Qtype}]; ok {
		resp.Answer = ans
	} else if ans, ok := w.answers[question{q.Name, dns.TypeCNAME}]; ok {
		resp.Answer = ans
	} else if !w.nameExists(q.Name) {
		resp.Rcode = dns.RcodeNameError
	}
	return resp, nil
}

func (w *world) nameExists(name string) bool {
	for q := range w.answers {
		if q.name == name {
			return true
		}
	}
	return false
}

func (w *world) validator() *Validator {
	return newValidator(w.exchange, []*dns.DS{w.root.key.ToDS(dns.SHA256)}, func() time.Time { return w.now })
}

func TestValidate(t *testing.T) {
	w := newWorld(t)
	v := w.validator()

	cases := []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"example.com.", dns.TypeA, "example.com.\t300\tIN\tA\t192.0.2.1"},
		{"EXAMPLE.com", dns.TypeA, "example.com.\t300\tIN\tA\t192.0.2.1"},
		{"www.example.com.", dns.TypeA, "example.com.\t300\tIN\tA\t192.0.2.1"},
		{"ptr.example.com.", dns.TypePTR, "ptr.example.com.\t300\tIN\tPTR\texample.com."},
		{"example.com.", dns.TypeSSHFP, "example.com.\t300\tIN\tSSHFP\t4 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"},
		{"example.com.", dns.TypeDS, "example.com.\t3600\tIN\tDS\t"},
	}
	for _, c := range cases {
		rrs, err := v.Validate(c.name, c.qtype)
		if err != nil {
			t.Errorf("%s %s: %v", c.name, dns.TypeToString[c.qtype], err)
			continue
		}
		if len(rrs) != 1 || !strings.HasPrefix(rrs[0].String(), c.want) {
			t.Errorf("%s %s: got %v, want %q", c.name, dns.TypeToString[c.qtype], rrs, c.want)
		}
	}

	// The built-in anchors must match the root KSKs, as published in https://data.iana.org/root-anchors/root-anchors.xml
	for _, key := range []string{
		". IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
		". IN DNSKEY 257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
	} {
		k := rr(t, key).(*dns.DNSKEY)
		if matchingDS(k, rootAnchors) == nil {
			t.Errorf("no root anchor for key tag %d", k.KeyTag())
		}
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		desc    string
		mutate  func(w *world)
		name    string
		qtype   uint16
		wantErr string
	}{
		{
			// The root DNSKEY RRset contains the anchored key, but is signed only by an attacker's key, which also signs the rest of the forged chain
			desc: "root DNSKEYs not signed by anchored key",
			mutate: func(w *world) {
				attacker := newZone(w.t, ".")
				w.set(attacker, w.root.key, attacker.key)
				w.set(attacker, w.com.key.ToDS(dns.SHA256))
			},
			wantErr: ".'s DNSKEY RRset is not signed by a key matching its DS records",
		},
		{
			desc: "answer for another name",
			mutate: func(w *world) {
				w.answers[question{"evil.example.com.", dns.TypeA}] = w.answers[question{"example.com.", dns.TypeA}]
			},
			name:    "evil.example.com.",
			wantErr: "no A records for evil.example.com.",
		},
		{
			desc: "expired signature",
			mutate: func(w *world) {
				w.inception, w.expiresAt = w.now.Add(-2*time.Hour), w.now.Add(-time.Hour)
				w.set(w.example, rr(w.t, "example.com. 300 IN A 192.0.2.1"))
			},
			wantErr: "outside validity period",
		},
		{
			desc: "record altered after signing",
			mutate: func(w *world) {
				w.answers[question{"example.com.", dns.TypeA}][0].(*dns.A).A = net.ParseIP("192.0.2.2")
			},
			wantErr: "no DNSKEY of example.com. verifies the signature",
		},
		{
			desc: "DS for a different key",
			mutate: func(w *world) {
				w.set(w.com, newZone(w.t, "example.com.").key.ToDS(dns.SHA256))
			},
			wantErr: "example.com.'s DNSKEY RRset is not signed by a key matching its DS records",
		},
		{
			desc: "signer not an ancestor",
			mutate: func(w *world) {
				w.set(newZone(w.t, "other.com."), rr(w.t, "example.com. 300 IN A 192.0.2.1"))
			},
			wantErr: "signer is not an ancestor of example.com.",
		},
		{
			desc: "DS signed by its own zone",
			mutate: func(w *world) {
				w.set(w.example, w.example.key.ToDS(dns.SHA256))
			},
			wantErr: "DS records signed by their own zone",
		},
		{
			desc: "unsigned answer",
			mutate: func(w *world) {
				w.answers[question{"example.com.", dns.TypeA}] = []dns.RR{rr(w.t, "example.com. 300 IN A 192.0.2.1")}
			},
			wantErr: "example.com. A has no RRSIG",
		},
		{
			desc: "wildcard-synthesised answer",
			mutate: func(w *world) {
				wild := rr(w.t, "*.example.com. 300 IN A 192.0.2.1")
				sig := w.sign(w.example, []dns.RR{wild})
				wild.Header().Name, sig.Hdr.Name = "foo.example.com.", "foo.example.com."
				w.answers[question{"foo.example.com.", dns.TypeA}] = []dns.RR{wild, sig}
			},
			name:    "foo.example.com.",
			wantErr: "synthesised from a wildcard",
		},
		{
			desc:    "missing DNSKEY",
			mutate:  func(w *world) { delete(w.answers, question{"example.com.", dns.TypeDNSKEY}) },
			wantErr: "example.com. has no DNSKEY records",
		},
		{
			desc:    "missing DS",
			mutate:  func(w *world) { delete(w.answers, question{"example.com.", dns.TypeDS}) },
			wantErr: "example.com. has no DS records",
		},
		{
			desc:    "NXDOMAIN",
			mutate:  func(*world) {},
			name:    "nonexistent.example.com.",
			wantErr: "querying nonexistent.example.com. A: NXDOMAIN",
		},
		{
			desc:    "CNAME loop",
			mutate:  func(*world) {},
			name:    "loop1.example.com.",
			wantErr: "more than 8 CNAMEs",
		},
	}
	for _, c := range cases {
		w := newWorld(t)
		c.mutate(w)
		name, qtype := c.name, c.qtype
		if name == "" {
			name = "example.com."
		}
		if qtype == 0 {
			qtype = dns.TypeA
		}
		rrs, err := w.validator().Validate(name, qtype)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: got %v, %v; want error containing %q", c.desc, rrs, err, c.wantErr)
		}
	}
}
