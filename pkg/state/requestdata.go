package state

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	hlutils "github.com/mt-inside/http-log/pkg/utils"

	"github.com/mt-inside/print-cert/internal/build"
	"github.com/mt-inside/print-cert/pkg/utils"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/output"
)

type RequestData struct {
	Timeout         time.Duration
	FollowRedirects bool

	// TODO: this should be on the other structure? Or just read straight from  the const tbh
	DnsSystemResolver string

	TlsClientPair *tls.Certificate
	TlsServingCAs []*x509.Certificate

	HttpMethod  string
	HttpForce11 bool
	HttpForce2  bool // Over TLS, offer only h2 in ALPN. Over plaintext, use h2c with prior knowledge (the default is HTTP/1.1, as few servers speak h2c)
	HttpForce3  bool // Necessarily forces QUIC too. h2 can also run over QUIC, but that's not supported by the library we use, so the two are coupled

	AuthKrb         bool
	AuthBasic       string
	AuthBearerToken string
	AuthBearerKey   crypto.PublicKey // Issuer's public key, to check the bearer token's signature

	BodyReader   io.Reader
	ExtraHeaders map[string]string
}

// RequestOpts are the user's options for the request. The mapstructure keys are the command-line option names.
type RequestOpts struct {
	Timeout         time.Duration `mapstructure:"timeout"`
	FollowRedirects bool          `mapstructure:"location"`
	Method          string        `mapstructure:"method"`
	ReqBody         string        `mapstructure:"req-body"`
	ReqHeaders      []string      `mapstructure:"req-header"` // key=value

	CAPaths        []string `mapstructure:"ca"`
	CertPath       string   `mapstructure:"cert"`
	KeyPath        string   `mapstructure:"key"`
	TLSAlgo        string   `mapstructure:"tls-algo"` // Algorithm for a generated self-signed client cert
	AuthBasic      string   `mapstructure:"auth-basic"`
	AuthBearerPath string   `mapstructure:"auth-bearer"`
	AuthBearerKey  string   `mapstructure:"auth-bearer-key"` // Path to the token issuer's public key
	AuthKerberos   bool     `mapstructure:"auth-kerberos"`
	Http11         bool     `mapstructure:"http-11"`
	Http2          bool     `mapstructure:"http-2"`
	Http3          bool     `mapstructure:"http-3"`
}

// Check checks constraints between the options
func (o RequestOpts) Check() error {
	var errs []error
	if (o.CertPath == "") != (o.KeyPath == "") {
		errs = append(errs, errors.New("cert and key must be given together"))
	}
	n := 0
	for _, b := range []bool{o.Http11, o.Http2, o.Http3} {
		if b {
			n++
		}
	}
	if n > 1 {
		errs = append(errs, errors.New("only one of http-11, http-2, and http-3 can be given"))
	}
	return errors.Join(errs...)
}

func RequestDataFromOpts(s output.TtyStyler, b bios.Bios, dnsResolverName string, o RequestOpts) *RequestData {
	requestData := &RequestData{
		Timeout:           o.Timeout,
		FollowRedirects:   o.FollowRedirects,
		DnsSystemResolver: dnsResolverName,
		HttpMethod:        o.Method,
		HttpForce11:       o.Http11,
		HttpForce2:        o.Http2,
		HttpForce3:        o.Http3,
		AuthKrb:           o.AuthKerberos,
		ExtraHeaders:      map[string]string{},
	}

	/* Load TLS material */

	if o.CertPath != "" && o.KeyPath != "" {
		pair, err := tls.LoadX509KeyPair(o.CertPath, o.KeyPath)
		b.Unwrap(err)
		requestData.TlsClientPair = &pair
	}
	if requestData.TlsClientPair == nil && o.TLSAlgo != "" {
		var err error
		ca, err := hlutils.GenSelfSignedCa(context.Background(), o.TLSAlgo, build.Name)
		b.Unwrap(err)
		requestData.TlsClientPair, err = hlutils.GenClientCert(context.Background(), build.Name, ca, o.TLSAlgo, build.Name)
		b.Unwrap(err)
	}

	for _, caPath := range o.CAPaths {
		bytes, err := os.ReadFile(caPath)
		b.CheckPrintErr(err)
		ca, err := codec.ParseCertificate(bytes)
		b.Unwrap(err)
		requestData.TlsServingCAs = append(requestData.TlsServingCAs, ca)
	}

	/* Load other request files */

	if o.AuthBasic != "" {
		// User is expected to provide bob:password
		requestData.AuthBasic = strings.TrimSpace(o.AuthBasic)
	}

	if o.AuthBearerPath != "" {
		bytes, err := os.ReadFile(o.AuthBearerPath)
		b.Unwrap(err)
		requestData.AuthBearerToken = strings.TrimSpace(string(bytes))
	}
	if o.AuthBearerKey != "" {
		key, warning, err := codec.LoadJWTValidationKey(o.AuthBearerKey)
		b.Unwrap(err)
		if warning != "" {
			b.PrintWarn(warning)
		}
		requestData.AuthBearerKey = key
	}

	/* Request body */
	if o.ReqBody != "" {
		requestData.BodyReader = strings.NewReader(o.ReqBody)
	}

	/* Request headers */
	for _, kv := range o.ReqHeaders {
		pair := strings.Split(kv, "=")
		if len(pair) != 2 {
			b.PrintWarn("Invalid format for --req-header")
		} else {
			requestData.ExtraHeaders[pair[0]] = pair[1]
		}
	}

	return requestData
}

type RoundTripData struct {
	TransportTarget string // addr[:port], where addr is name or IP

	TlsEnabled bool
	// Name to send for SNI, might be empty
	TlsServerName string
	// Name to validate presented certs against, shouldn't be empty
	TlsValidateName string

	HttpHost string
	HttpPath *url.URL
}

func DeriveRoundTripData(s output.TtyStyler, b bios.Bios, target, host, sni, path string, tls bool) *RoundTripData {
	rtd := &RoundTripData{}

	rtd.TransportTarget = target

	// HTTP/1.1 Host. Either:
	// - explicitly given value, or
	// - connection target, be that name or IP, with non-standard ports appended
	// https://www.w3.org/Protocols/rfc2616/rfc2616-sec14.html#sec14.23
	rtd.HttpHost = host
	if rtd.HttpHost == "" {
		rtd.HttpHost = target
		if h, p := hlutils.SplitHostMaybePort(target); (tls && p == "443") || (!tls && p == "80") {
			if strings.Contains(h, ":") { // IPv6 literal
				h = "[" + h + "]"
			}
			rtd.HttpHost = h
		}
	}

	pathParts, err := url.Parse(path)
	b.Unwrap(err)
	rtd.HttpPath = pathParts

	rtd.TlsEnabled = tls

	// SNI and cert validation want a bare name or IP: Host may carry a port, and IPv6 literals are bracketed
	hostName, _ := hlutils.SplitHostMaybePort(rtd.HttpHost)
	hostName = strings.TrimSuffix(strings.TrimPrefix(hostName, "["), "]")

	// TLS SNI ServerName field.
	rtd.TlsServerName = "" // Field is optional
	if utils.ServerNameConformant(sni) {
		rtd.TlsServerName = sni
	}
	if rtd.TlsServerName == "" && utils.ServerNameConformant(hostName) {
		rtd.TlsServerName = hostName
	}

	// Name to validate received certs against - fall back some non-empty string, even if it is an IP
	rtd.TlsValidateName = rtd.TlsServerName
	if rtd.TlsValidateName == "" {
		rtd.TlsValidateName = hostName
	}

	return rtd
}
