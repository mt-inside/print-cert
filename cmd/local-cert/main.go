package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/logrusorgru/aurora/v4"
	"github.com/spf13/cobra"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/output"

	"github.com/mt-inside/print-cert/internal/build"
)

func main() {
	cmd := &cobra.Command{
		Use:   "local-cert file|-",
		Short: "Describe the PEM-encoded objects in a file, or stdin",
		Long: "Describe the PEM-encoded objects in a file, or stdin (-): X.509 certificates (grouped into chains), CSRs, public keys, " +
			"and private keys (PKCS#8, PKCS#1, SEC1, OpenSSH; passphrase-protected ones are described without decrypting them).",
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

	path := args[0]

	var bytes []byte
	var err error

	if path == "-" {
		si := bufio.NewReader(os.Stdin)
		bytes, err = io.ReadAll(si)
	} else {
		bytes, err = os.ReadFile(path)
	}
	b.Unwrap(err)

	printed := false
	emit := func(str string) {
		if printed {
			fmt.Println()
		}
		fmt.Print(str)
		printed = true
	}

	// Certs are collected and rendered together at the end, so they can be grouped into chains.
	var certs []*x509.Certificate
	blocks := 0

	for rest := bytes; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		blocks++

		// Certs and CSRs are parsed with x509 directly: codec.ParseCertificate and codec.ParseCertificateRequest return a nil error on parse failure.
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			b.Unwrap(err)
			certs = append(certs, cert)
		case "CERTIFICATE REQUEST":
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			b.Unwrap(err)
			emit(s.CertificateRequest(csr))
		case "PUBLIC KEY":
			// codec.ParsePublicKey decodes only the first PEM block of its input, so this block is re-encoded on its own.
			key, err := codec.ParsePublicKey(pem.EncodeToMemory(block))
			b.Unwrap(err)
			emit(s.Key("public key", key))
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			// Likewise only decodes the first PEM block of its input
			key, err := codec.ParsePrivateKey(pem.EncodeToMemory(block))
			if encErr, ok := errors.AsType[*codec.EncryptedPrivateKeyError](err); ok {
				emit(s.EncryptedPrivateKey(encErr))
				break
			}
			b.Unwrap(err)
			emit(s.Key("private key", key.Public()))
		default:
			b.PrintWarn(fmt.Sprintf("Skipping unsupported PEM block type: %s", block.Type))
		}
	}

	if blocks == 0 {
		b.PrintErr("Input contains no PEM-encoded data")
		os.Exit(1)
	}

	for _, chain := range codec.GroupChains(certs) {
		emit(s.ServingCertChain(chain))
	}
}
