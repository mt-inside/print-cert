//go:generate stringer -linecomment -type=sshfpKeyAlgorithm,sshfpFingerprintType

package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/davecgh/go-spew/spew"
	"github.com/logrusorgru/aurora/v4"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/tetratelabs/telemetry"
	"github.com/tetratelabs/telemetry/scope"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/output"
	"github.com/mt-inside/http-log/pkg/zaplog"

	"github.com/mt-inside/print-cert/internal/build"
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
	cmd := &cobra.Command{
		Use:     "sshfp name",
		Short:   "Print a name's SSHFP records, if they validate with DNSSEC",
		Version: build.Version,
		Args:    cobra.ExactArgs(1),
		Run:     appMain,
	}
	cmd.Flags().StringP("verbosity", "v", "error", "Log verbosity: none, error, info, or debug (debug shows the DNSSEC validation working)")

	if err := viper.BindPFlags(cmd.Flags()); err != nil {
		panic(err)
	}

	// Cobra prints the error, and usage
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func appMain(cmd *cobra.Command, args []string) {
	log := zaplog.New()
	scope.UseLogger(log)
	switch strings.ToLower(viper.GetString("verbosity")) {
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
		log.Error("Unknown log level", fmt.Errorf("log level %s invalid", viper.GetString("verbosity")))
	}

	s := output.NewTtyStyler(aurora.New(aurora.WithColors(true)))
	b := bios.NewTtyBios(s)

	validator, err := dnssec.NewFromResolvConf("/etc/resolv.conf", 5*time.Second)
	b.Unwrap(err)

	results, err := validator.Validate(args[0], dns.TypeSSHFP)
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
