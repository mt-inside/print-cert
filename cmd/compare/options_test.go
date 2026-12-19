package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func defaultOptions() options {
	return options{
		Timeout:   5 * time.Second,
		CAPaths:   []string{},
		Requests:  true,
		Path:      "/",
		refTarget: "a.example",
		newTarget: "b.example",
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

func TestParseOptions(t *testing.T) {
	cases := []struct {
		desc string
		args []string
		env  map[string]string
		want func(*options)
	}{
		{desc: "defaults", want: func(*options) {}},
		{
			desc: "request options",
			args: []string{"-s", "s.example", "-a", "h.example", "-p", "/x", "-P", "--timeout=1m", "--http-2", "-C", "x.pem,y.pem", "-c", "c.pem", "-k", "k.pem", "--auth-bearer", "t", "-n"},
			want: func(o *options) {
				o.SNI, o.Host, o.Path, o.NoTLS, o.Timeout, o.Http2 = "s.example", "h.example", "/x", true, time.Minute, true
				o.CAPaths, o.CertPath, o.KeyPath, o.AuthBearerPath, o.AuthKerberos = []string{"x.pem", "y.pem"}, "c.pem", "k.pem", "t", true
			},
		},
		{
			desc: "print options",
			args: []string{"-vlLdDtTmM", "-V=false"},
			want: func(o *options) {
				o.Trace, o.Tcp, o.TcpFull, o.Dns, o.DnsFull, o.Tls, o.TlsFull, o.Http, o.HttpFull, o.Requests = true, true, true, true, true, true, true, true, true, false
			},
		},
		{
			desc: "environment variables",
			args: []string{"--http-11"},
			env:  map[string]string{"COMPARE_AUTH_BEARER": "t", "COMPARE_HTTP_2": "false"},
			want: func(o *options) { o.AuthBearerPath, o.Http11 = "t", true },
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			isolate(t, c.env)
			got, err := parseOptions(append(c.args, "a.example", "b.example"))
			if err != nil {
				t.Fatal(err)
			}
			want := defaultOptions()
			c.want(&want)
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
		wantErr string
	}{
		{desc: "one target", args: []string{"a.example"}, wantErr: "accepts 2 arg(s), received 1"},
		{desc: "unknown flag", args: []string{"--bearer", "t", "a.example", "b.example"}, wantErr: "unknown flag: --bearer"},
		{desc: "two HTTP versions", args: []string{"--http-11", "a.example", "b.example"}, env: map[string]string{"COMPARE_HTTP_2": "true"}, wantErr: "only one of http-11, http-2, and http-3"},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			isolate(t, c.env)
			got, err := parseOptions(c.args)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("got %+v, %v; want error containing %q", got, err, c.wantErr)
			}
		})
	}
}
