package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/mt-inside/http-log/pkg/output"

	"github.com/mt-inside/print-cert/internal/build"
	"github.com/mt-inside/print-cert/internal/config"
	"github.com/mt-inside/print-cert/pkg/state"
)

// Keys are the long option names: used for flags, config file keys, and (prefixed, upper-cased, - to _) environment variables.
type options struct {
	state.RequestOpts `mapstructure:",squash"`
	state.PrintOpts   `mapstructure:",squash"`

	SNI      string `mapstructure:"sni"`
	Host     string `mapstructure:"host"`
	Path     string `mapstructure:"path"`
	NoTLS    bool   `mapstructure:"no-tls"`
	Interval int    `mapstructure:"interval"`

	TimestampFormat string `mapstructure:"timestamps"` // Mapped to PrintOpts.Timestamps
	Verbosity       string `mapstructure:"verbosity"`

	target string // The positional argument

	// isSet reports whether an option was given, ie not left at its default
	isSet func(key string) bool
}

const envPrefix = "PRINTCERT"

// check checks constraints between options, and values not checked as flags (ie from environment variables and the config file).
// These aren't cobra flag groups, as those look at which flags were given, not at values from all sources.
func (o *options) check() error {
	errs := []error{o.Check()} // RequestOpts.Check
	if _, ok := timestampTypes[o.TimestampFormat]; !ok {
		errs = append(errs, fmt.Errorf("invalid value %q for timestamps: must be one of none, abs, rel", o.TimestampFormat))
	}
	if o.Http3 && o.NoTLS {
		errs = append(errs, errors.New("http-3 needs TLS, so can't be used with no-tls"))
	}
	return errors.Join(errs...)
}

var timestampTypes = map[string]output.TimestampType{
	"none": output.TimestampNone,
	"abs":  output.TimestampAbsolute,
	"rel":  output.TimestampRelative,
}

// enumFlag is a flag value that must be one of a fixed set
type enumFlag struct {
	value   string
	choices []string
}

func (e *enumFlag) String() string { return e.value }
func (e *enumFlag) Type() string   { return strings.Join(e.choices, "|") } // Shown as the value placeholder in --help
func (e *enumFlag) Set(v string) error {
	if !slices.Contains(e.choices, v) {
		return fmt.Errorf("must be one of %s", strings.Join(e.choices, ", "))
	}
	e.value = v
	return nil
}

// parseOptions parses args (excluding the program name), environment variables, and any config file.
// Cobra prints any error. It returns nil options and nil error if nothing should be run, eg --help was given.
func parseOptions(args []string) (*options, error) {
	var opts *options
	v := viper.New()

	cmd := &cobra.Command{
		Use:   build.Name + " target[:port]",                             // Yes, should contain argv[0] (this is parsed out and used as Cobra's idea of what we're called)
		Short: "Inspect the DNS, TCP, TLS, and HTTP of a single request", // Not shown in help when Long is set; used by eg docs generators
		Long: "HTTP version: over TLS, HTTP/2 is offered via ALPN, falling back to HTTP/1.1 if the server doesn't support it. " +
			"Plaintext (--no-tls) uses HTTP/1.1, since few servers accept h2c. " +
			"--http-11, --http-2, and --http-3 force a version.\n\n" +
			"Note: all summaries are enabled by default. Disable with --foo=false\n\n" +
			config.Help(envPrefix, build.Name, "no-tls", "true"),
		Example: build.Name + " localhost:8080 -v debug --timestamps rel -d=false -B\n" +
			"https://office.com/setup => " + build.Name + " -L office.com --path /setup\n" +
			"http://neverssl.com => " + build.Name + " --no-tls neverssl.com",
		Version: build.Version,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true // Usage is for errors in the arguments; any from here on aren't

			if err := config.Load(v, cmd.Flags(), envPrefix, build.Name); err != nil {
				return err
			}
			var o options
			if err := v.Unmarshal(&o); err != nil {
				return err
			}
			if err := o.check(); err != nil {
				return err
			}
			o.Timestamps = timestampTypes[o.TimestampFormat]
			o.target = args[0]
			o.isSet = v.IsSet
			opts = &o
			return nil
		},
	}
	cmd.SetArgs(args)

	// Print our version if the user gets the flags wrong
	// - parse errors call Usage()
	// - -h calls Help(), which calls Usage()
	defaultUsage := cmd.UsageFunc()
	cmd.SetUsageFunc(func(c *cobra.Command) error {
		fmt.Println(build.NameAndVersion())
		fmt.Println()
		return defaultUsage(c)
	})

	fs := cmd.Flags()
	// pflag doesn't support flag groups, but we can at least preserve a grouped order
	fs.SortFlags = false

	config.AddFlag(fs, build.Name)

	/* Request */
	fs.StringP("sni", "", "", "TLS SNI ServerName")
	fs.StringP("host", "", "", "HTTP Host / :authority header")
	fs.StringP("method", "", "GET", "HTTP method")
	fs.StringP("path", "", "/", "HTTP path to request")
	fs.StringP("req-body", "", "", "HTTP body to send in request")
	fs.StringSliceP("req-header", "", []string{}, "HTTP headers to send in request, format: key=value")
	fs.DurationP("timeout", "", 5*time.Second, "Timeout for each individual network operation. 0 means no limit")

	/* TLS and auth */
	fs.BoolP("no-tls", "p", false, "Make a plaintext 'HTTP' connection rather than a TLS 'HTTPS' connection")
	fs.StringSliceP("ca", "C", []string{}, "Path(s) to TLS server CA certificate(s)")
	fs.StringP("cert", "c", "", "Path to TLS client certificate")
	fs.StringP("key", "k", "", "Path to TLS client key")
	fs.StringP("tls-algo", "K", "", "Algorithm to use for generating self-signed client cert")
	fs.String("auth-basic", "", "Username/password pair for HTTP basic auth, of the form user:password")
	fs.String("auth-bearer", "", "Path to file whose contents should be used as Authorization: Bearer token")
	fs.String("auth-bearer-key", "", "Path to the [JWK[S],PEM]-encoded (determined by file extension) public key of the bearer token's issuer. If given, the token's signature is checked")
	fs.BoolP("auth-kerberos", "", false, "Negotiate Kerberos auth")
	fs.BoolP("http-11", "", false, "Force HTTP/1.1 (over TLS, don't offer h2 in ALPN)")
	fs.BoolP("http-2", "", false, "Force HTTP/2 (over TLS, offer only h2 in ALPN; over plaintext, use h2c with prior knowledge)")
	fs.BoolP("http-3", "", false, "Force HTTP/3 (attempts QUIC/UDP connection ONLY)")

	/* Output */
	// t for Transport or TCP
	fs.BoolP("transport", "t", true, "Print important transport (TCP) info")
	fs.BoolP("transport-full", "T", false, "Print all transport (TCP) info")
	fs.BoolP("dns", "d", true, "Print important DNS info")
	fs.BoolP("dns-full", "D", false, "Show detailed DNS testing for the given addr (note: this is just indicative; the system resolver is used to make the actual connection)")
	// s for SSL
	fs.BoolP("tls", "s", true, "Print important agreed TLS parameters")
	fs.BoolP("tls-full", "S", false, "Print all agreed TLS parameters")
	// m for Metadata
	fs.BoolP("http", "m", true, "Print important HTTP response metadata")
	fs.BoolP("http-full", "M", false, "Print all HTTP response metadata")
	fs.BoolP("body", "b", true, "Print truncated HTTP response body")
	fs.BoolP("body-full", "B", false, "Print full HTTP response body")

	// Recall: it's --foo=false for Viper, not --no-foo
	fs.BoolP("requests", "V", false, "Print summary of the requests being sent. Nothing that can't be inferred from the arguments provided, but this option spells it out")
	fs.Var(&enumFlag{value: "none", choices: []string{"none", "abs", "rel"}}, "timestamps", "Print timestamps: none, abs (UTC time of day), or rel (seconds, to 1µs, since just before the TCP connection was dialled)")
	fs.StringP("verbosity", "v", "error", "Trace requests/responses as they happen, in addition to printing info at the end")

	/* Command */
	fs.BoolP("location", "L", false, "Follow redirects")
	fs.IntP("interval", "r", 0, "Repeat the probe every n seconds. Not provided / 0 means don't repeat")

	if err := v.BindPFlags(fs); err != nil {
		return nil, err
	}

	if err := cmd.Execute(); err != nil {
		return nil, err
	}
	return opts, nil
}
