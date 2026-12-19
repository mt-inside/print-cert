package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// setup makes a flag set with one option, and a home directory with the given default config files (name -> contents)
func setup(t *testing.T, defaults map[string]string) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("TEST_CONFIG_FILE", "")
	t.Setenv("TEST_HOST", "")

	if len(defaults) > 0 {
		dir, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		dir = filepath.Join(dir, "print-cert")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, contents := range defaults {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	AddFlag(fs, "test")
	fs.String("host", "default", "")
	v := viper.New()
	if err := v.BindPFlags(fs); err != nil {
		t.Fatal(err)
	}
	return v, fs
}

func TestLoad(t *testing.T) {
	explicit := filepath.Join(t.TempDir(), "explicit.yaml")
	if err := os.WriteFile(explicit, []byte("host: explicit\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		desc     string
		defaults map[string]string
		args     []string
		env      map[string]string
		want     string
	}{
		{desc: "no config file", want: "default"},
		{desc: "default YAML file", defaults: map[string]string{"test.yaml": "host: yaml\n"}, want: "yaml"},
		{desc: "default TOML file", defaults: map[string]string{"test.toml": "host = \"toml\"\n"}, want: "toml"},
		{desc: "other commands' files are ignored", defaults: map[string]string{"other.yaml": "host: other\n"}, want: "default"},
		{desc: "--config-file replaces the default", defaults: map[string]string{"test.yaml": "host: yaml\n"}, args: []string{"--config-file", explicit}, want: "explicit"},
		{desc: "config file from environment", env: map[string]string{"TEST_CONFIG_FILE": explicit}, want: "explicit"},
		{desc: "--config-file= reads none", defaults: map[string]string{"test.yaml": "host: yaml\n"}, args: []string{"--config-file="}, want: "default"},
		{desc: "environment overrides config file", defaults: map[string]string{"test.yaml": "host: yaml\n"}, env: map[string]string{"TEST_HOST": "env"}, want: "env"},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			v, fs := setup(t, c.defaults)
			for k, val := range c.env {
				t.Setenv(k, val)
			}
			if err := fs.Parse(c.args); err != nil {
				t.Fatal(err)
			}
			if err := Load(v, fs, "TEST", "test"); err != nil {
				t.Fatal(err)
			}
			if got := v.GetString("host"); got != c.want {
				t.Errorf("host = %q, want %q", got, c.want)
			}
		})
	}
}

func TestLoadErrors(t *testing.T) {
	cases := []struct {
		desc     string
		defaults map[string]string
		args     []string
		wantErr  string
	}{
		{desc: "two default files", defaults: map[string]string{"test.yaml": "", "test.json": "{}"}, wantErr: "more than one config file"},
		{desc: "unparseable default file", defaults: map[string]string{"test.json": "{"}, wantErr: "reading config file"},
		{desc: "unknown key", defaults: map[string]string{"test.yaml": "nope: 1\n"}, wantErr: `unknown option "nope"`},
		{desc: "nested key", defaults: map[string]string{"test.yaml": "foo:\n  bar: 1\n"}, wantErr: `unknown option "foo.bar"`},
		{desc: "missing explicit file", args: []string{"--config-file", "/nonexistent/c.yaml"}, wantErr: "reading config file"},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			v, fs := setup(t, c.defaults)
			if err := fs.Parse(c.args); err != nil {
				t.Fatal(err)
			}
			err := Load(v, fs, "TEST", "test")
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("got %v; want error containing %q", err, c.wantErr)
			}
		})
	}
}
