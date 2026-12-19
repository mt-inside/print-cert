package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/davecgh/go-spew/spew"
	"github.com/logrusorgru/aurora/v4"
	"github.com/tetratelabs/telemetry"
	"github.com/tetratelabs/telemetry/scope"

	"github.com/mt-inside/print-cert/pkg/probes"
	"github.com/mt-inside/print-cert/pkg/state"
	"github.com/mt-inside/print-cert/pkg/utils"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/zaplog"

	"github.com/mt-inside/http-log/pkg/output"
)

/* TODO
* - show dane and other stati of name
*
* - gather all errors with errors.Join (at the end of main, if >0 don't actually execute).
*   - have a bios function to print all of them as err/warn/etc
 */

func init() {
	spew.Config.DisableMethods = true
	spew.Config.DisablePointerMethods = true
}

func main() {
	opts, err := parseOptions(os.Args[1:])
	// Cobra prints any error
	if err != nil {
		os.Exit(1)
	}
	if opts == nil {
		return
	}
	appMain(opts)
}

func appMain(opts *options) {

	// TODO: think about arch parity between this and http-log
	// - "golang aparatus" strapped up to fill out state objects
	//   - via ingest functions eg IngestTlsCS - a bunch of codec should be state-object members?
	//   - (optional) trace as things are happening
	// - something that prints that state (along with request/daemonState)
	//   - NOT a state obj member, but an outputter like http-log
	//   - print-cert probably also wants a logger version too, so it can be automated easily
	// - all of this uses styler / bios (and are allowed to print themselves, esp the strings that styler returns)

	log := zaplog.New()
	scope.UseLogger(log)
	switch strings.ToLower(opts.Verbosity) {
	case "debug":
		scope.SetAllScopes(telemetry.LevelDebug)
	case "info":
		scope.SetAllScopes(telemetry.LevelInfo)
	case "error":
		scope.SetAllScopes(telemetry.LevelError)
	case "none":
		scope.SetAllScopes(telemetry.LevelNone)
	default:
		scope.SetAllScopes(telemetry.LevelError)
		log.Error("Unknown log level", fmt.Errorf("log level %s invalid", opts.Verbosity))
	}

	// TODO: styler and bios to a TUI package
	// - styler should only return strings (use stringbuffer)
	s := output.NewTtyStyler(aurora.New(aurora.WithColors(true)))
	b := bios.NewTtyBios(s)

	if !utils.ServerNameConformant(opts.SNI) {
		b.PrintErr("SNI ServerName cannot be an IP or contain a port number. Ignoring supplied value.")
		os.Exit(1)
	}

	// --tls defaults on, so only warn if the user explicitly asked for TLS printing
	if opts.NoTLS && (opts.isSet("tls") || opts.isSet("tls-full")) {
		b.PrintWarn("TLS printing options have no effect when TLS is disabled")
	}

	// h2 and h3 require tls (see http-log)
	// On upgrades:
	// - h1 -> h2 - not so much an upgrade, negotiated by ALPN. Think there's also another way for the server to heavily hint at a move to h2?
	// - h1/2 -> h3 - alt-svc header
	// printing
	// - dns module should look for https and SVCB RRs, print them
	// - -m (httpSummary) should extract, parse, and call out any h3 upgrade offers from alt-svc
	//   - and should also note DNS signals of h3 availability
	// philosophy: we're a low-level transport inspector, not a client; we don't do redirects unless told (mantra: don't make >1 connection)
	// What we do with flags etc
	// - just go straight to h3 if --http-3 (even if no DNS)
	// - look for DNS records, and do h3 if they say so, unless --no-http-3
	// - follow alt-svc if redirects are enabled (message that alt-svc not followed if they're off, like with location header)
	// - ie with no flags, you'll get one connection, but it'll be what a client would have done
	// - but with flags can force h1 (tcp & no alpn to h2), h1/h2 (tcp despite any dns/alt-svc), h3

	if opts.AuthBearerKey != "" && opts.AuthBearerPath == "" {
		b.PrintErr("--auth-bearer-key needs --auth-bearer")
		os.Exit(1)
	}

	requestData := state.RequestDataFromOpts(s, b, probes.DnsResolverName, opts.RequestOpts)
	printOpts := opts.PrintOpts

	/* Execute */

	period := opts.Interval
	for {
		rtData := state.DeriveRoundTripData(s, b, opts.target, opts.Host, opts.SNI, opts.Path, !opts.NoTLS)
		probes.Probe(s, b, requestData, rtData, printOpts, printOpts.DnsFull, printOpts.Body || printOpts.BodyFull)
		if period <= 0 {
			break
		}
		fmt.Println()
		fmt.Println()
		time.Sleep(time.Duration(period) * time.Second)
	}
}
