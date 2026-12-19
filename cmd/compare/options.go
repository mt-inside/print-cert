package main

import (
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/mt-inside/print-cert/pkg/state"
)

// Keys are the long option names.
type options struct {
	state.RequestOpts `mapstructure:",squash"`
	state.PrintOpts   `mapstructure:",squash"`

	SNI   string `mapstructure:"sni"`
	Host  string `mapstructure:"host"`
	Path  string `mapstructure:"path"`
	NoTLS bool   `mapstructure:"no-tls"`

	refTarget, newTarget string // The positional arguments
}

// parseOptions parses args (excluding the program name).
// Cobra prints any error. It returns nil options and nil error if nothing should be run, eg --help was given.
func parseOptions(args []string) (*options, error) {
	var opts *options
	v := viper.New()

	cmd := &cobra.Command{
		Use:  "reference-target[:port] comparison-target[:port]",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true // Usage is for errors in the arguments; any from here on aren't

			var o options
			if err := v.Unmarshal(&o); err != nil {
				return err
			}
			o.refTarget, o.newTarget = args[0], args[1]
			opts = &o
			return nil
		},
	}
	cmd.SetArgs(args)
	fs := cmd.Flags()

	/* Request */
	fs.StringP("sni", "s", "", "TLS SNI ServerName")
	fs.StringP("host", "a", "", "HTTP Host / :authority header")
	fs.StringP("path", "p", "/", "HTTP path to request")
	fs.Duration("timeout", 5*time.Second, "Timeout for each individual network operation")
	fs.BoolP("http-11", "", false, "Force HTTP/1.1 (over TLS, don't offer h2 in ALPN)")
	fs.BoolP("http-2", "", false, "Force HTTP/2 (over TLS, offer only h2 in ALPN; over plaintext, use h2c with prior knowledge)")

	/* Output */
	fs.BoolP("trace", "v", false, "Trace requests/responses as they happen, in addition to printing info at the end")
	fs.BoolP("requests", "V", true, "Print summary of the requests being sent. Nothing that can't be inferred from the arguments provided, but this option spells it out")
	fs.BoolP("transport", "l", false, "Print important transport (TCP) info")
	fs.BoolP("transport-full", "L", false, "Print all transport (TCP) info")
	fs.BoolP("dns", "d", false, "Show detailed DNS testing for the given addr (note: this is just indicative; the system resolver is used to make the actual connection)")
	fs.BoolP("dns-full", "D", false, "Show detailed DNS testing for the given addr (note: this is just indicative; the system resolver is used to make the actual connection)")
	fs.BoolP("tls", "t", false, "Print important agreed TLS parameters")
	fs.BoolP("tls-full", "T", false, "Print all agreed TLS parameters")
	fs.BoolP("http", "m", false, "Print important HTTP response metadata")
	fs.BoolP("http-full", "M", false, "Print all HTTP response metadata")

	/* TLS and auth */
	fs.BoolP("no-tls", "P", false, "Make a plaintext 'HTTP' connection rather than a TLS 'HTTPS' connection")
	fs.StringP("ca", "C", "", "Path to TLS server CA certificate file")
	fs.StringP("cert", "c", "", "Path to TLS client certificate file")
	fs.StringP("key", "k", "", "Path to TLS client key file")
	fs.String("bearer", "", "Path to file whose contents should be used as Authorization: Bearer token")
	fs.BoolP("kerberos", "n", false, "Negotiate Kerberos auth")

	cmd.MarkFlagsMutuallyExclusive("http-11", "http-2")

	if err := v.BindPFlags(fs); err != nil {
		return nil, err
	}

	if err := cmd.Execute(); err != nil {
		return nil, err
	}
	return opts, nil
}
