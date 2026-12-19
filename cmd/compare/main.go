package main

import (
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/logrusorgru/aurora/v4"
	dmp "github.com/sergi/go-diff/diffmatchpatch"
	"github.com/tetratelabs/log"
	"github.com/tetratelabs/telemetry"
	"github.com/tetratelabs/telemetry/scope"

	"github.com/mt-inside/print-cert/pkg/probes"
	"github.com/mt-inside/print-cert/pkg/state"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/output"
)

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

	log := log.NewFlattened()
	scope.UseLogger(log)
	scope.SetAllScopes(telemetry.LevelDebug)

	s := output.NewTtyStyler(aurora.New(aurora.WithColors(true)))
	b := bios.NewTtyBios(s)

	requestData := state.RequestDataFromOpts(s, b, probes.DnsResolverName, opts.RequestOpts)
	printOpts := opts.PrintOpts

	/* Begin */

	fmt.Printf("Testing new host %v against reference host %v\n", s.Addr(opts.newTarget), s.Addr(opts.refTarget))

	/* Check reference */

	fmt.Print(s.Banner("Reference host"))

	refRtData := state.DeriveRoundTripData(s, b, opts.refTarget, opts.Host, opts.SNI, opts.Path, !opts.NoTLS)
	refBody := probes.Probe(s, b, requestData, refRtData, printOpts, printOpts.DnsFull, true)

	/* Check new */

	fmt.Print(s.Banner("New IP"))

	newRtData := state.DeriveRoundTripData(s, b, opts.newTarget, opts.Host, opts.SNI, opts.Path, !opts.NoTLS)
	newBody := probes.Probe(s, b, requestData, newRtData, printOpts, printOpts.DnsFull, true)

	/* Body diff */

	fmt.Print(s.Banner("Body Differences"))

	if !utf8.Valid(refBody) || !utf8.Valid(newBody) {
		b.PrintWarn("one or more response bodies aren't valid utf-8; diff engine might do unexpected things")
	}
	differ := dmp.New()
	diffs := differ.DiffMain(string(refBody), string(newBody), true)

	if len(diffs) == 1 && diffs[0].Type == dmp.DiffEqual {
		b.PrintOk("response bodies equal")
	} else {
		b.PrintWarn("response bodies differ")
		fmt.Println(differ.DiffPrettyText(diffs))
	}

	os.Exit(0)
}

/*
   fun as ./script.go

   current:
   * hit it with an http/s GET /
   * show redirects
   * show server and other fun headers
   new:
   * hit new ip (arg) with same tcp, http etc
   * use host header from current dns
   * diff replies

   run me in jenkins as a regression test
*/
