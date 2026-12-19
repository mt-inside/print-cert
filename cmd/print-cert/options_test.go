package main

import (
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

func TestParseOptions(t *testing.T) {
	cases := []struct {
		desc   string
		args   []string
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
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			got, err := parseOptions(append(c.args, "example.com"))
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
		wantErr string
	}{
		{desc: "bad choice", args: []string{"--timestamps", "utc", "example.com"}, wantErr: "must be one of none, abs, rel"},
		{desc: "bad duration", args: []string{"--timeout", "soon", "example.com"}, wantErr: "timeout"},
		{desc: "unknown flag", args: []string{"--nope", "example.com"}, wantErr: "unknown flag: --nope"},
		{desc: "no target", args: nil, wantErr: "accepts 1 arg(s), received 0"},
		{desc: "two targets", args: []string{"a.example", "b.example"}, wantErr: "accepts 1 arg(s), received 2"},
		{desc: "cert without key", args: []string{"-c", "c.pem", "example.com"}, wantErr: "they must all be set; missing [key]"},
		{desc: "http-3 without TLS", args: []string{"--http-3", "-p", "example.com"}, wantErr: "none of the others can be"},
		{desc: "two HTTP versions", args: []string{"--http-11", "--http-2", "example.com"}, wantErr: "none of the others can be"},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			got, err := parseOptions(c.args)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("got %+v, %v; want error containing %q", got, err, c.wantErr)
			}
		})
	}
}
