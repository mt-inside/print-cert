// Package dnssec validates DNS answers against the DNSSEC chain of trust, from the root zone's trust anchors down.
//
// Only positive answers are validated: NXDOMAIN, no-data answers, and unsigned zones are reported as errors, as there is no NSEC/NSEC3 denial-of-existence proof checking.
// Answers synthesised from wildcards are also reported as errors, as proving that no closer name exists needs NSEC/NSEC3.
// Trust anchors are built in; there is no RFC 5011 automatic update.
package dnssec

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// rootAnchors are the root zone KSKs' DS records, from https://data.iana.org/root-anchors/root-anchors.xml
var rootAnchors = []*dns.DS{
	mustDS(". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"), // KSK-2017
	mustDS(". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"), // KSK-2024
}

const maxCNAMEs = 8

// ednsBufSize is the DNS Flag Day 2020 recommendation; larger responses fall back to TCP.
const ednsBufSize = 1232

func mustDS(s string) *dns.DS {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr.(*dns.DS)
}

type exchangeFunc func(*dns.Msg) (*dns.Msg, error)

// Validator fetches records, and the DNSSEC records needed to validate them, from one recursive resolver.
type Validator struct {
	exchange exchangeFunc
	anchors  []*dns.DS
	now      func() time.Time
}

// New returns a Validator that queries the resolver at server (host:port).
func New(server string, timeout time.Duration) *Validator {
	exchange := func(m *dns.Msg) (*dns.Msg, error) {
		c := dns.Client{Timeout: timeout}
		resp, _, err := c.Exchange(m, server)
		if err == nil && resp.Truncated {
			c.Net = "tcp"
			resp, _, err = c.Exchange(m, server)
		}
		return resp, err
	}
	return newValidator(exchange, rootAnchors, time.Now)
}

// NewFromResolvConf returns a Validator that queries the first server in the given resolv.conf file.
func NewFromResolvConf(path string, timeout time.Duration) (*Validator, error) {
	cfg, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, err
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("no DNS servers in %s", path)
	}
	return New(net.JoinHostPort(cfg.Servers[0], cfg.Port), timeout), nil
}

func newValidator(exchange exchangeFunc, anchors []*dns.DS, now func() time.Time) *Validator {
	return &Validator{exchange: exchange, anchors: anchors, now: now}
}

// Validate returns name's records of type qtype, following and validating any CNAMEs, if every link is validated from the root trust anchors.
// The error says why the answer couldn't be validated.
func (v *Validator) Validate(name string, qtype uint16) ([]dns.RR, error) {
	zoneKeys := map[string][]*dns.DNSKEY{} // validated DNSKEY sets, by zone
	name = dns.CanonicalName(name)

	for range maxCNAMEs + 1 {
		resp, err := v.query(name, qtype)
		if err != nil {
			return nil, err
		}

		rrset, sigs := extract(resp.Answer, name, qtype)
		if len(rrset) != 0 {
			if err := v.verifyRRset(rrset, sigs, zoneKeys); err != nil {
				return nil, err
			}
			return rrset, nil
		}

		cname, cnameSigs := extract(resp.Answer, name, dns.TypeCNAME)
		if len(cname) == 0 {
			return nil, fmt.Errorf("no %s records for %s", dns.TypeToString[qtype], name)
		}
		if err := v.verifyRRset(cname, cnameSigs, zoneKeys); err != nil {
			return nil, err
		}
		name = dns.CanonicalName(cname[0].(*dns.CNAME).Target)
	}

	return nil, fmt.Errorf("more than %d CNAMEs", maxCNAMEs)
}

// query asks for name's records with their RRSIGs (DO), and without the resolver's own validation (CD), so a resolver that fails validation still returns the records for us to judge.
func (v *Validator) query(name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.CheckingDisabled = true
	m.SetEdns0(ednsBufSize, true)

	resp, err := v.exchange(m)
	if err != nil {
		return nil, fmt.Errorf("querying %s %s: %w", name, dns.TypeToString[qtype], err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("querying %s %s: %s", name, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}
	return resp, nil
}

// extract returns the RRset of the given owner and type, and the RRSIGs covering it.
// Records for any other owner are ignored, so that a validly signed record for some other name can't be accepted as an answer.
func extract(rrs []dns.RR, owner string, rrtype uint16) (rrset []dns.RR, sigs []*dns.RRSIG) {
	for _, rr := range rrs {
		h := rr.Header()
		if h.Class != dns.ClassINET || dns.CanonicalName(h.Name) != owner {
			continue
		}
		if h.Rrtype == rrtype {
			rrset = append(rrset, rr)
		}
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == rrtype {
			sigs = append(sigs, sig)
		}
	}
	return
}

// verifyRRset checks that at least one of sigs is a valid signature over rrset by a validated key of the signing zone.
func (v *Validator) verifyRRset(rrset []dns.RR, sigs []*dns.RRSIG, zoneKeys map[string][]*dns.DNSKEY) error {
	h := rrset[0].Header()
	desc := h.Name + " " + dns.TypeToString[h.Rrtype]

	if len(sigs) == 0 {
		return fmt.Errorf("%s has no RRSIG: zone is unsigned, or the resolver strips DNSSEC records", desc)
	}

	// Joined onto one line, as callers print errors inline
	var errs []string
	for _, sig := range sigs {
		err := v.checkSig(sig, rrset, zoneKeys)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Sprintf("%s RRSIG by %s key %d: %v", desc, sig.SignerName, sig.KeyTag, err))
	}
	return errors.New(strings.Join(errs, "; "))
}

func (v *Validator) checkSig(sig *dns.RRSIG, rrset []dns.RR, zoneKeys map[string][]*dns.DNSKEY) error {
	h := rrset[0].Header()
	signer := dns.CanonicalName(sig.SignerName)

	if !dns.IsSubDomain(signer, h.Name) {
		return fmt.Errorf("signer is not an ancestor of %s", h.Name)
	}
	// A zone's DS records are published, and signed, by its parent. Requiring that also ensures the walk up the tree terminates.
	if h.Rrtype == dns.TypeDS && signer == dns.CanonicalName(h.Name) {
		return errors.New("DS records signed by their own zone")
	}
	if int(sig.Labels) < dns.CountLabel(h.Name) {
		return errors.New("answer is synthesised from a wildcard, which isn't supported")
	}
	if !sig.ValidityPeriod(v.now()) {
		return fmt.Errorf("outside validity period %s to %s", dns.TimeToString(sig.Inception), dns.TimeToString(sig.Expiration))
	}

	keys, err := v.zoneKeys(signer, zoneKeys)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key.KeyTag() == sig.KeyTag && key.Algorithm == sig.Algorithm {
			if err := sig.Verify(key, rrset); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("no DNSKEY of %s verifies the signature", signer)
}

// zoneKeys returns zone's DNSKEY RRset, once validated: it must be signed by one of its keys that matches a DS record, which is either a validated record from the parent zone or, for the root, a trust anchor.
func (v *Validator) zoneKeys(zone string, cache map[string][]*dns.DNSKEY) ([]*dns.DNSKEY, error) {
	if keys, ok := cache[zone]; ok {
		return keys, nil
	}

	var dsSet []*dns.DS
	if zone == "." {
		dsSet = v.anchors
	} else {
		var err error
		dsSet, err = v.delegation(zone, cache)
		if err != nil {
			return nil, err
		}
	}

	resp, err := v.query(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	rrset, sigs := extract(resp.Answer, zone, dns.TypeDNSKEY)
	if len(rrset) == 0 {
		return nil, fmt.Errorf("%s has no DNSKEY records", zone)
	}
	keys := make([]*dns.DNSKEY, 0, len(rrset))
	for _, rr := range rrset {
		keys = append(keys, rr.(*dns.DNSKEY))
	}

	for _, sig := range sigs {
		if !sig.ValidityPeriod(v.now()) {
			continue
		}
		for _, key := range keys {
			if key.Flags&dns.REVOKE != 0 || !matchesDS(key, dsSet) {
				continue
			}
			if key.KeyTag() == sig.KeyTag && key.Algorithm == sig.Algorithm && sig.Verify(key, rrset) == nil {
				cache[zone] = keys
				return keys, nil
			}
		}
	}
	return nil, fmt.Errorf("%s's DNSKEY RRset is not signed by a key matching its DS records", zone)
}

// delegation returns zone's validated DS RRset, fetched from its parent.
func (v *Validator) delegation(zone string, cache map[string][]*dns.DNSKEY) ([]*dns.DS, error) {
	resp, err := v.query(zone, dns.TypeDS)
	if err != nil {
		return nil, err
	}
	rrset, sigs := extract(resp.Answer, zone, dns.TypeDS)
	if len(rrset) == 0 {
		return nil, fmt.Errorf("%s has no DS records: delegation to it is unsigned", zone)
	}
	if err := v.verifyRRset(rrset, sigs, cache); err != nil {
		return nil, err
	}
	dsSet := make([]*dns.DS, 0, len(rrset))
	for _, rr := range rrset {
		dsSet = append(dsSet, rr.(*dns.DS))
	}
	return dsSet, nil
}

func matchesDS(key *dns.DNSKEY, dsSet []*dns.DS) bool {
	for _, ds := range dsSet {
		if ds.KeyTag != key.KeyTag() || ds.Algorithm != key.Algorithm {
			continue
		}
		// ToDS hashes the key's owner name too, so a key of another zone won't match
		if computed := key.ToDS(ds.DigestType); computed != nil && strings.EqualFold(computed.Digest, ds.Digest) {
			return true
		}
	}
	return false
}
