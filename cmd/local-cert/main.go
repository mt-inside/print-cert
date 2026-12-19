package main

import (
	"bufio"
	"fmt"
	"io"
	"os"

	"github.com/logrusorgru/aurora/v4"
	"github.com/spf13/cobra"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/output"
	"github.com/mt-inside/http-log/pkg/pemfile"

	"github.com/mt-inside/print-cert/internal/build"
)

func main() {
	cmd := &cobra.Command{
		Use:   "local-cert file|-",
		Short: "Describe the PEM-encoded objects in a file, or stdin",
		Long: "Describe the PEM-encoded objects in a file, or stdin (-): X.509 certificates (grouped into chains), OpenSSL trusted certificates, CSRs, CRLs, " +
			"PKCS #7 / CMS structures (their certificates and CRLs), public keys (PKIX, PKCS#1), " +
			"private keys (PKCS#8, PKCS#1, SEC1, OpenSSL DSA, OpenSSH; passphrase-protected ones are described without decrypting them), " +
			"and EC, DH, and DSA parameters. A block that can't be parsed is reported, and the rest still described; the exit code is then 1.",
		Version: build.Version,
		Args:    cobra.ExactArgs(1),
		Run:     appMain,
	}

	// Cobra prints the error, and usage
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func appMain(cmd *cobra.Command, args []string) {
	s := output.NewTtyStyler(aurora.New(aurora.WithColors(true)))
	b := bios.NewTtyBios(s)

	var bytes []byte
	var err error
	if path := args[0]; path == "-" {
		bytes, err = io.ReadAll(bufio.NewReader(os.Stdin))
	} else {
		bytes, err = os.ReadFile(path)
	}
	b.Unwrap(err)

	// Errors are rendered in the output, in place
	out, errs := pemfile.Describe(s, bytes)
	fmt.Print(out)
	if len(errs) != 0 {
		os.Exit(1)
	}
}
