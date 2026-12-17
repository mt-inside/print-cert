package state

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/quic-go/quic-go/logging"
	"github.com/spf13/viper"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/output"
	"github.com/mt-inside/http-log/pkg/parser"
	"github.com/mt-inside/http-log/pkg/utils"
)

type PrintOpts struct {
	Dns, DnsFull    bool
	Tcp, TcpFull    bool
	Tls, TlsFull    bool
	Http, HttpFull  bool
	Body, BodyFull  bool
	Trace, Requests bool
	Timestamps      output.TimestampType
}

func PrintOptsFromViper() PrintOpts {
	var ts output.TimestampType
	switch viper.GetString("timestamps") {
	case "none":
		ts = output.TimestampNone
	case "abs":
		ts = output.TimestampAbsolute
	case "rel":
		ts = output.TimestampRelative
	default:
		panic("Unknown timestamp option (input to this function should be sanitised)")
	}

	pO := &PrintOpts{
		Dns: viper.GetBool("dns"), DnsFull: viper.GetBool("dns-full"),
		Tcp: viper.GetBool("transport"), TcpFull: viper.GetBool("transport-full"),
		Tls: viper.GetBool("tls"), TlsFull: viper.GetBool("tls-full"),
		Http: viper.GetBool("http"), HttpFull: viper.GetBool("http-full"),
		Body: viper.GetBool("body"), BodyFull: viper.GetBool("body-full"),

		Trace: viper.GetBool("trace"), Requests: viper.GetBool("requests"),
		Timestamps: ts,
	}

	return *pO
}

/* On timestamps:
* - We can't time every field, the protocols don't work like that
* - What we want to time is each step of the protocols thus related groups of data
* - What we _can_ time is when Go calls our callbacks, which is a close-ish approximation to that, modulo some quirks in the ways it handles various protocols
* - Haven't bothered with a Timing{T, time.Time} type for the timed things, because there's only a few of them that are
 */
type ResponseData struct {
	StartTime time.Time

	DnsSystemResolves []string

	TransportError      error
	TransportConnTime   time.Time
	TransportRemoteAddr net.Addr
	TransportLocalAddr  net.Addr
	TransportVersion    logging.Version // Protocol version, iff QUIC

	TlsClientCertRequest     bool
	TlsClientCertRequestTime time.Time
	TlsClientCertRequestSigs []tls.SignatureScheme // The server's signature_algorithms in its CertificateRequest, ie what our client cert can sign with

	TlsServerCerts     []*x509.Certificate
	TlsServerCertsTime time.Time

	TlsComplete bool
	// There is no way to know handshake complete time. VerifyConnection isn't it, cause it's actually called before we send the client cert in (qv)
	TlsAgreedVersion     uint16
	TlsAgreedCipherSuite uint16
	TlsAgreedCurveID     tls.CurveID // Key exchange mechanism; 0 if not (EC)DHE, eg TLS 1.2 RSA key exchange
	TlsHelloRetryRequest bool
	TlsServerName        string
	TlsAgreedALPN        string
	TlsOCSPStapled       bool

	HttpError         error
	HttpHeadersTime   time.Time
	HttpProto         string
	HttpStatusCode    int // stdlib has no special type for this
	HttpStatusMessage string
	HttpHeaders       http.Header
	HttpContentLength int64
	HttpCompressed    bool
	HttpRatelimit     *HttpRatelimit
	HttpCORS          *HttpCORS

	BodyError        error
	BodyCompleteTime time.Time
	BodyBytes        []byte

	RedirectTarget *url.URL
}

type HttpRatelimit struct {
	Bucket   uint64
	Remain   uint64
	Reset    time.Duration
	Policies []HttpRatelimitPolicy
}
type HttpRatelimitPolicy struct {
	Bucket uint64
	Window time.Duration
}

type HttpCORS struct {
	Origin        string
	Methods       []string
	Headers       []string
	ExposeHeaders []string
	Credentials   bool
	MaxAge        int64
}

func NewResponseData() *ResponseData {
	return &ResponseData{}
}

func (pD *ResponseData) Print(
	s output.TtyStyler,
	b bios.Bios,
	requestData *RequestData,
	rtData *RoundTripData,
	pO PrintOpts,
) {
	// TODO: check all summaries and fulls with the new indentingBuilder. All features on, and internet DNS so -D prints something meaningful
	var op output.IndentingBuilder
	var skipping bool

	// TODO: make work for aborted responses. Mostly about how we call it
	// - work out how to test an abort in each section (and document, and script if possible)
	//   - [x] no internet at all (ie no routes, no local IP to initiate connections)
	//   - [ ] internet up but no packets flow (eg all sections are conn timeout)
	//   - [ ] DNS: dns server that is port closed / returns garbage
	//   - [x] TCP: port closed
	//   - [x] TLS: abort due to can't handshake - something (httplog) offering ancient ciphers
	//   - [x] HTTP Head: garbage / close pipe mid-header
	//   - [x] HTTP body: close pipe mid-body - don't think this is ever an error?
	// - probably: a "completed" bool for each section (either print its values, or "not available due to abort")

	if pO.Dns || pO.DnsFull {
		op.Block(s.Banner("DNS"))
		op.Line(s.Info("Using the Go stdlib lookup functions (rather than manual queries). Which, in this build, are calling..."))
		op.Linef("Resolver: %s.", s.Noun(requestData.DnsSystemResolver))
		op.Linef("TCP addresses: %s", s.List(pD.DnsSystemResolves, output.AddrStyle))
	}

	if !skipping && (pO.Tcp || pO.TcpFull) {
		op.Block(s.Banner("TRANSPORT"))
		if pD.TransportError != nil {
			skipping = true
			op.Line(s.RenderErr(pD.TransportError.Error()))
		}

		op.Printf("%s", s.Timestamp(pD.TransportConnTime, pO.Timestamps, &pD.StartTime))
		if pD.TransportVersion != 0 { // NB: h2 can run over quic too, so don't check HTTP version here
			op.Print(s.Noun(fmt.Sprintf("QUIC %s", pD.TransportVersion)))
		} else {
			op.Print(s.Noun("TCP"))
		}
		op.Linef(
			" connected %s -> %s",
			s.Addr(pD.TransportLocalAddr),
			s.Addr(pD.TransportRemoteAddr),
		)
	}

	if !skipping && (rtData.TlsEnabled && (pO.Tls || pO.TlsFull)) {
		op.Block(s.Banner("TLS"))
		skipping = !pD.TlsComplete // can't really get tls Errors (they're private and wrapped), but can infer from this

		if !pD.TlsComplete {
			op.Line(s.RenderWarn("TLS handshake did not complete. It can fail at any point, so all, some, or none of the following might be incomplete"))
			// TLS errors come back from client.Do(), so this is where they end up. Print it here, because skipping means the HTTP section won't
			if pD.HttpError != nil {
				op.Line(s.RenderErr(pD.HttpError.Error()))
			}
			op.NewLine()
		}

		if pO.Requests {
			op.Line("Request: ")
			if rtData.TlsServerName != "" {
				op.Linef("SNI ServerName %s", s.Addr(rtData.TlsServerName))
			} else {
				// If an explicit --sni is given which is invalid, we'll already have error'd out
				op.Line(s.RenderWarn("Not sending SNI ServerName. Either provide one explicitly with --sni, or give a --host or target that's a valid SNI."))
			}
			op.NewLine()
		}

		/* Serving cert chain */

		op.Linef("%sServing cert chain", s.Timestamp(pD.TlsServerCertsTime, pO.Timestamps, &pD.StartTime))
		op.Indent()

		// This verification would normally happen automatically, and we'd be given these chains as args to VerifyPeerCertificate()
		// However a failed validation would cause client.Do() to return early with that error, and we want to carry on
		// This we set InsecureSkipVerify to stop the early bail out, and basically recreate the default checks ourselves
		// If caCert is nil ServingCertChainVerified() will use system roots to verify
		// The name given is verified against the cert.
		op.Block(s.VerifiedServingCertChain(pD.TlsServerCerts, requestData.TlsServingCAs, rtData.TlsValidateName, pO.TlsFull))

		op.Dedent()

		/* Client cert auth */

		if pD.TlsClientCertRequest {
			op.Tabs()
			// TODO: with the timestamp versions, move this into the two branches
			op.Print(s.Timestamp(pD.TlsClientCertRequestTime, pO.Timestamps, &pD.StartTime))
			if requestData.TlsClientPair == nil {
				op.Println(s.RenderWarn("Server asked for a client cert but none configured (-c/-k). Not presenting a cert, this might cause the server to abort the handshake."))
			} else {
				// need a daemonData with these things in (reused)
				op.Println("Presenting client cert chain")
				if pO.TlsFull {
					op.Indent()
					op.Block(s.ClientCertChain(codec.ChainFromCertificate(requestData.TlsClientPair)))
					op.Dedent()
				}
			}
			op.NewLine()
		}

		/* TLS agreement summary */

		// TODO: useful TLS info checklist
		// - [x] HSTS
		// - [x] OCSP pinning
		// - [x] HPKP: obsolete, but may as well print it if it's present (not print anything when it's not)
		// - [ ] Certificate Transparency: understand it, do stuff. Is a header? Is also stuff in the OCSP bundle?
		// - [ ] DNS CAA records: should investigate and print in the TLS section
		// - [ ] DANE
		// CORS headers aren't really meaningful cause they'll only be sent if the request includes an Origin header
		op.Linef("%s handshake complete with %s",
			s.Noun(tls.VersionName(pD.TlsAgreedVersion)),
			s.Addr(pD.TlsServerName),
		)
		op.Indent()
		var serverKey crypto.PublicKey
		if len(pD.TlsServerCerts) > 0 {
			serverKey = pD.TlsServerCerts[0].PublicKey
		}
		if pD.TlsAgreedVersion >= tls.VersionTLS13 {
			printTLSAgreed13(&op, s, pD, serverKey)
		} else {
			printTLSAgreed12(&op, s, pD, serverKey)
		}
		if pD.TlsClientCertRequest && requestData.TlsClientPair != nil && len(requestData.TlsClientPair.Certificate) > 0 {
			// We're Go, so this is exact: crypto/tls picks the server's first preference that our key supports
			op.Linef("Client handshake signature (CertificateVerify) %s", s.HandshakeSignature(pD.TlsAgreedVersion, codec.HeadFromCertificate(requestData.TlsClientPair).PublicKey, pD.TlsClientCertRequestSigs, "client", "server"))
		}
		op.Linef("ALPN proto %s", s.Noun(pD.TlsAgreedALPN))
		op.Linef("OCSP info stapled to response? %s", s.YesNo(pD.TlsOCSPStapled))
		op.Linef("HSTS? %s", s.YesNo(pD.HttpHeaders.Get("Strict-Transport-Security") != ""))
		if pD.HttpHeaders.Get("Public-Key-Pins") != "" || pD.HttpHeaders.Get("Public-Key-Pins-Report-Only") != "" {
			// Don't print an angry red "no" if not present, because it's obsolete
			op.Linef("HPKP? %s", s.Ok("yes (Not currently parsed or validated)"))
		}
		op.Dedent()
	}

	if !skipping && (pO.Http || pO.HttpFull) {
		op.Block(s.Banner("HTTP"))
		if pD.HttpError != nil {
			skipping = true
			op.Line(s.RenderErr(pD.HttpError.Error()))
		}

		if pO.Requests {
			op.Linef("Request: Host %s %s %s %s", s.Addr(rtData.HttpHost), s.Verb(requestData.HttpMethod), s.UrlPath(rtData.HttpPath), s.Map(utils.MapValuesStringToAny(requestData.ExtraHeaders), output.NounStyle))
			op.Indent()
			if requestData.AuthBearerToken != "" {
				if token, err := parser.JWTString(requestData.AuthBearerToken, requestData.AuthBearerKey); token != nil {
					op.Linef("Presented bearer token: %s", s.JWTFull(token))
					if requestData.AuthBearerKey != nil {
						op.Linef("Bearer token signature and claims valid? %s", s.YesError(err))
					} else {
						op.Linef("Bearer token claims valid? %s", s.YesError(err))
					}
				} else {
					op.Linef("Presented bearer token: %s", s.Info("not a JWT (eg an opaque access token)"))
				}
			}
			op.NewLine()
			op.Dedent()
		}

		op.Tabs()
		op.Printf("%s%s", s.Timestamp(pD.HttpHeadersTime, pO.Timestamps, &pD.StartTime), s.Noun(pD.HttpProto))
		switch {
		case pD.HttpStatusCode < 400:
			op.Printf(" %s", s.Ok(pD.HttpStatusMessage))
		case pD.HttpStatusCode < 500:
			op.Printf(" %s", s.Warn(pD.HttpStatusMessage))
		default:
			op.Printf(" %s", s.Fail(pD.HttpStatusMessage))
		}
		op.Printf(" from %s", s.Noun(pD.HttpHeaders.Get("server")))
		op.NewLine()

		op.Indent()

		/* HEADERS */

		if !pO.HttpFull {
			op.Linef("claimed %s bytes of %s", s.Bright(strconv.FormatInt(pD.HttpContentLength, 10)), s.Noun(pD.HttpHeaders.Get("content-type")))
			if pD.HttpCompressed {
				op.Linef("content was transparently decompressed; length information will not be accurate")
			}
		} else {
			for k, vs := range pD.HttpHeaders {
				op.Linef("%s: %v", s.Addr(k), s.Noun(strings.Join(vs, ",")))
			}
		}

		/* RATELIMIT */

		if pD.HttpRatelimit != nil {
			op.NewLine()
			op.Tabs()
			op.Printf("Ratelimit: policies")
			for _, policy := range pD.HttpRatelimit.Policies {
				op.Printf(" %s/%s", s.Number(policy.Bucket), s.Duration(policy.Window))
			}
			op.Printf("; soonest expiring bucket %s/%s, resets in %s", s.Number(pD.HttpRatelimit.Remain), s.Number(pD.HttpRatelimit.Bucket), s.Duration(pD.HttpRatelimit.Reset))
			op.NewLine()
		}

		/* CORS */

		if pD.HttpCORS != nil {
			op.NewLine()
			op.Tabs()
			op.Println("CORS in effect:")

			op.Indent()

			op.Tabs()
			op.Printf("Allowed origin(s): %s\n", s.Noun(pD.HttpCORS.Origin))

			op.Tabs()
			op.Printf("Allowed methods: %s\n", s.List(pD.HttpCORS.Methods, output.VerbStyle))

			op.Tabs()
			op.Printf("Allowed request headers: %s\n", s.List(pD.HttpCORS.Headers, output.AddrStyle))

			op.Tabs()
			op.Printf("Headers to expose to requester: %s\n", s.List(pD.HttpCORS.ExposeHeaders, output.AddrStyle))

			op.Tabs()
			op.Printf("Credentialed: %s\n", s.YesNo(pD.HttpCORS.Credentials))

			op.Tabs()
			op.Printf("Cache for: %s\n", s.Noun(pD.HttpCORS.MaxAge))

			op.Dedent()
		}

		op.Dedent()
	}

	if !skipping && (pO.Body || pO.BodyFull) {
		op.Block(s.Banner("Body"))
		if pD.BodyError != nil {
			skipping = true
			op.Line(s.RenderErr(pD.BodyError.Error()))
		}

		bodyLen := len(pD.BodyBytes)
		op.Linef("%s%s bytes of body actually read",
			s.Timestamp(pD.BodyCompleteTime, pO.Timestamps, &pD.StartTime),
			s.Bright(strconv.FormatInt(int64(bodyLen), 10)),
		)
		op.Indent()
		op.Linef("Valid utf-8? %s", s.YesNo(utf8.Valid(pD.BodyBytes)))
		op.Dedent()
		op.NewLine()

		printLen := min(bodyLen, 72)
		if pO.BodyFull {
			printLen = bodyLen
		}

		// TODO should share a print-body with all the other places that do this, which should check it's UTF, print that status, deal with elision, etc
		op.Printf("%v", string(pD.BodyBytes[0:printLen])) // assumes utf8
		if bodyLen > printLen {
			op.Printf("<%d bytes elided>", bodyLen-printLen)
		}
		if bodyLen > 0 {
			op.NewLine()
		}
	}

	if !skipping && (pD.RedirectTarget != nil) {
		op.Block(s.Banner("Redirect"))

		op.Linef("Redirected to %s", s.Addr(pD.RedirectTarget.String()))
		op.Indent()
		if requestData.FollowRedirects {
			op.Line("following...")
		} else {
			op.Line("Not following redirects, enable with --location")
		}
		op.Dedent()
	}

	op.Output()
}

func printTLSAgreed13(op *output.IndentingBuilder, s output.TtyStyler, pD *ResponseData, serverKey crypto.PublicKey) {
	op.Linef("Key exchange (group) %s", s.Noun(pD.TlsAgreedCurveID))
	op.Linef("Cypher suite (AEAD & HKDF hash) %s", s.Noun(tls.CipherSuiteName(pD.TlsAgreedCipherSuite)))
	// We can't see the server's preferences, so this lists the candidates if its key supports several
	op.Linef("Server handshake signature (CertificateVerify) %s", s.HandshakeSignature(pD.TlsAgreedVersion, serverKey, nil, "server", "client"))
	if pD.TlsHelloRetryRequest {
		op.Linef("HelloRetryRequest? %s", s.Warn("yes (server rejected our key share guess; costs an extra round trip)"))
	} else {
		op.Linef("HelloRetryRequest? %s", s.Info("no"))
	}
}

// printTLSAgreed12 is for TLS 1.2 and earlier
func printTLSAgreed12(op *output.IndentingBuilder, s output.TtyStyler, pD *ResponseData, serverKey crypto.PublicKey) {
	rsaKex := pD.TlsAgreedCurveID == 0 // crypto/tls: 0 means RSA key exchange; it doesn't do finite-field DHE
	if rsaKex {
		op.Linef("Key exchange %s %s", s.Noun("RSA"), s.Warn("(we encrypt the premaster secret to the server cert's key; no forward secrecy)"))
	} else {
		op.Linef("Key exchange %s, curve %s", s.Noun("ECDHE"), s.Noun(pD.TlsAgreedCurveID))
	}
	op.Linef("Cypher suite (key exchange, auth, cypher & MAC) %s", s.Noun(tls.CipherSuiteName(pD.TlsAgreedCipherSuite)))
	if rsaKex {
		op.Linef("Server handshake signature %s %s", s.Noun("none"), s.Info("(with RSA key exchange, the server proves it holds the key by decrypting)"))
	} else {
		op.Linef("Server handshake signature (ServerKeyExchange) %s", s.HandshakeSignature(pD.TlsAgreedVersion, serverKey, nil, "server", "client"))
	}
}
