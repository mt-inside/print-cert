package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mt-inside/http-log/pkg/output"
)

func defaultOptions() options {
	return options{
		Timeout:         5 * time.Second,
		Method:          "GET",
		ReqHeaders:      []string{},
		CAPaths:         []string{},
		Dns:             true,
		Tcp:             true,
		Tls:             true,
		Http:            true,
		Body:            true,
		Timestamps:      output.TimestampNone,
		Path:            "/",
		TimestampFormat: "none",
		Verbosity:       "error",
		target:          "example.com",
	}
}

// isolate stops the user's environment variables and default config file affecting the test, and sets env
func isolate(t *testing.T, env map[string]string) {
	t.Helper()
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, envPrefix+"_") {
			t.Setenv(k, "") // Empty variables are ignored
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	for k, v := range env {
		t.Setenv(k, v)
	}
}

// writeConfig writes a config file, named for its format, and returns its path
func writeConfig(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseOptions(t *testing.T) {
	cases := []struct {
		desc   string
		args   []string
		env    map[string]string
		config [2]string // file name, contents
		want   func(*options)
		tlsSet bool
	}{
		{desc: "defaults", want: func(*options) {}},
		{
			desc: "request options",
			args: []string{"--method", "POST", "--req-header", "a=b,c=d", "--req-header", "e=f", "--timeout=1m", "-L", "-C", "x.pem,y.pem", "-c", "c.pem", "-k", "k.pem", "--auth-bearer", "t", "--auth-kerberos", "--http-2"},
			want: func(o *options) {
				o.Method, o.ReqHeaders, o.Timeout, o.FollowRedirects = "POST", []string{"a=b", "c=d", "e=f"}, time.Minute, true
				o.CAPaths, o.CertPath, o.KeyPath, o.AuthBearerPath, o.AuthKerberos, o.Http2 = []string{"x.pem", "y.pem"}, "c.pem", "k.pem", "t", true, true
			},
		},
		{
			desc: "print options, combined short flags",
			args: []string{"-DSB", "-s=false", "-d=false", "--timestamps", "rel", "-V"},
			want: func(o *options) {
				o.DnsFull, o.TlsFull, o.BodyFull, o.Tls, o.Dns, o.Requests = true, true, true, false, false, true
				o.TimestampFormat, o.Timestamps = "rel", output.TimestampRelative
			},
			tlsSet: true,
		},
		{
			desc: "target options",
			args: []string{"--sni", "a.example", "--host", "b.example", "--path", "/x", "-p", "-r", "3", "-v", "debug"},
			want: func(o *options) {
				o.SNI, o.Host, o.Path, o.NoTLS, o.Interval, o.Verbosity = "a.example", "b.example", "/x", true, 3, "debug"
			},
		},
		{
			desc: "environment variables",
			env:  map[string]string{"PRINTCERT_NO_TLS": "true", "PRINTCERT_TLS": "false", "PRINTCERT_TIMEOUT": "30s", "PRINTCERT_CA": "x.pem,y.pem", "PRINTCERT_TIMESTAMPS": "abs"},
			want: func(o *options) {
				o.NoTLS, o.Tls, o.Timeout, o.CAPaths = true, false, 30*time.Second, []string{"x.pem", "y.pem"}
				o.TimestampFormat, o.Timestamps = "abs", output.TimestampAbsolute
			},
			tlsSet: true,
		},
		{
			desc:   "YAML config file",
			config: [2]string{"c.yaml", "tls-full: true\nreq-header: [a=b, c=d]\ntimeout: 2m\nhost: h.example\ninterval: 5\n"},
			want: func(o *options) {
				o.TlsFull, o.ReqHeaders, o.Timeout, o.Host, o.Interval = true, []string{"a=b", "c=d"}, 2*time.Minute, "h.example", 5
			},
		},
		{
			desc:   "TOML config file",
			config: [2]string{"c.toml", "tls = false\nca = [\"x.pem\"]\n"},
			want:   func(o *options) { o.Tls, o.CAPaths = false, []string{"x.pem"} },
			tlsSet: true,
		},
		{
			desc:   "JSON config file",
			config: [2]string{"c.json", `{"timestamps": "rel", "auth-basic": "u:p"}`},
			want: func(o *options) {
				o.TimestampFormat, o.Timestamps, o.AuthBasic = "rel", output.TimestampRelative, "u:p"
			},
		},
		{
			desc:   "flags override environment, which overrides config file",
			args:   []string{"--path", "/flag"},
			env:    map[string]string{"PRINTCERT_PATH": "/env", "PRINTCERT_HOST": "env.example"},
			config: [2]string{"c.yaml", "path: /config\nhost: config.example\nsni: config.example\n"},
			want:   func(o *options) { o.Path, o.Host, o.SNI = "/flag", "env.example", "config.example" },
		},
		{
			desc:   "options combined across sources",
			args:   []string{"-k", "k.pem", "--http-2"},
			config: [2]string{"c.yaml", "cert: c.pem\nhttp-11: true\n"},
			env:    map[string]string{"PRINTCERT_HTTP_11": "false"},
			want:   func(o *options) { o.CertPath, o.KeyPath, o.Http2 = "c.pem", "k.pem", true },
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			isolate(t, c.env)
			args := c.args
			if c.config[0] != "" {
				args = append(args, "--config-file", writeConfig(t, c.config[0], c.config[1]))
			}

			got, err := parseOptions(append(args, "example.com"))
			if err != nil {
				t.Fatal(err)
			}
			if got.isSet("tls") != c.tlsSet {
				t.Errorf("isSet(tls) = %v, want %v", got.isSet("tls"), c.tlsSet)
			}

			want := defaultOptions()
			c.want(&want)
			got.isSet = nil
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("got  %+v\nwant %+v", *got, want)
			}
		})
	}
}

func TestParseOptionsErrors(t *testing.T) {
	cases := []struct {
		desc    string
		args    []string
		env     map[string]string
		config  [2]string
		wantErr string
	}{
		{desc: "bad choice by flag", args: []string{"--timestamps", "utc"}, wantErr: "must be one of none, abs, rel"},
		{desc: "bad choice by environment", env: map[string]string{"PRINTCERT_TIMESTAMPS": "utc"}, wantErr: `invalid value "utc" for timestamps`},
		{desc: "bad choice by config file", config: [2]string{"c.yaml", "timestamps: utc\n"}, wantErr: `invalid value "utc" for timestamps`},
		{desc: "bad duration", env: map[string]string{"PRINTCERT_TIMEOUT": "soon"}, wantErr: "timeout"},
		{desc: "unknown flag", args: []string{"--nope"}, wantErr: "unknown flag: --nope"},
		{desc: "two targets", args: []string{"b.example"}, wantErr: "accepts 1 arg(s), received 2"},
		{desc: "cert without key", args: []string{"-c", "c.pem"}, wantErr: "cert and key must be given together"},
		{desc: "key in config, without cert", config: [2]string{"c.yaml", "key: k.pem\n"}, wantErr: "cert and key must be given together"},
		{desc: "http-3 without TLS", args: []string{"--http-3"}, env: map[string]string{"PRINTCERT_NO_TLS": "true"}, wantErr: "http-3 needs TLS"},
		{desc: "two HTTP versions", args: []string{"--http-2"}, config: [2]string{"c.yaml", "http-11: true\n"}, wantErr: "only one of http-11, http-2, and http-3"},
		{desc: "missing config file", args: []string{"--config-file", "/nonexistent/c.yaml"}, wantErr: "reading config file"},
		{desc: "unknown config file key", config: [2]string{"c.yaml", "nope: 1\n"}, wantErr: `unknown option "nope" in config file`},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			isolate(t, c.env)
			args := c.args
			if c.config[0] != "" {
				args = append(args, "--config-file", writeConfig(t, c.config[0], c.config[1]))
			}

			got, err := parseOptions(append(args, "example.com"))
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("got %+v, %v; want error containing %q", got, err, c.wantErr)
			}
		})
	}
}
