//go:generate stringer -linecomment -type=sshfpKeyAlgorithm,sshfpFingerprintType

package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/davecgh/go-spew/spew"
	"github.com/logrusorgru/aurora/v4"
	"github.com/miekg/dns"
	"github.com/tetratelabs/telemetry"
	"github.com/tetratelabs/telemetry/scope"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/output"
	"github.com/mt-inside/http-log/pkg/zaplog"

	"github.com/mt-inside/print-cert/pkg/dnssec"
)

func init() {
	spew.Config.DisableMethods = true
	spew.Config.DisablePointerMethods = true
}

type sshfpKeyAlgorithm uint8

const (
	sshfpKeyAlgorithmReserved sshfpKeyAlgorithm = 0 // Reserved
	sshfpKeyAlgorithmRSA      sshfpKeyAlgorithm = 1 // RSA
	sshfpKeyAlgorithmDSA      sshfpKeyAlgorithm = 2 // DSA
	sshfpKeyAlgorithmECDSA    sshfpKeyAlgorithm = 3 // ECDSA
	sshfpKeyAlgorithmEd25519  sshfpKeyAlgorithm = 4 // Ed25519
	sshfpKeyAlgorithmEd448    sshfpKeyAlgorithm = 6 // Ed448
)

type sshfpFingerprintType uint8

const (
	sshfpFingerprintTypeReserved sshfpFingerprintType = 0 // Reserved
	sshfpFingerprintTypeSHA1     sshfpFingerprintType = 1 // SHA-1
	sshfpFingerprintTypeSHA256   sshfpFingerprintType = 2 // SHA-256
)

func main() {
	verbose := flag.Bool("v", false, "Print the DNSSEC validation working")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [-v] name\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	scope.UseLogger(zaplog.New())
	scope.SetAllScopes(telemetry.LevelError)
	if *verbose {
		scope.SetAllScopes(telemetry.LevelDebug)
	}

	s := output.NewTtyStyler(aurora.New(aurora.WithColors(true)))
	b := bios.NewTtyBios(s)

	validator, err := dnssec.NewFromResolvConf("/etc/resolv.conf", 5*time.Second)
	b.Unwrap(err)

	results, err := validator.Validate(flag.Arg(0), dns.TypeSSHFP)
	b.Unwrap(err)

	fmt.Println("DNSSEC ok")

	for _, r := range results {
		sshfp := r.(*dns.SSHFP)
		fmt.Printf(
			"Key: %s. Fingerprint: %s %s\n",
			sshfpKeyAlgorithm(sshfp.Algorithm).String(),
			sshfpFingerprintType(sshfp.Type).String(),
			sshfp.FingerPrint,
		)
	}
}
