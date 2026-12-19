// Package config adds environment variables and a config file to a command's flags.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/mt-inside/print-cert/internal/build"
)

const fileFlag = "config-file"

var exts = []string{"yaml", "yml", "toml", "json"}

// defaultPathDisplay is how the default path is shown in help, eg $HOME/.config/print-cert/print-cert.{yaml,yml,toml,json}
func defaultPathDisplay(name string) string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "<user config dir>"
	}
	return filepath.Join(dir, build.Name, name) + ".{" + strings.Join(exts, ",") + "}"
}

// AddFlag adds the --config-file flag. name is the command's name, used for its default config file.
func AddFlag(flags *pflag.FlagSet, name string) {
	flags.String(fileFlag, "", "Path to a YAML, TOML, or JSON config file, keyed by option name. Default "+defaultPathDisplay(name)+", if it exists. --"+fileFlag+"= reads none")
}

// Help describes the environment variables and config file, for a command's long help. key and value are an example option.
func Help(envPrefix, name, key, value string) string {
	envKey := envPrefix + "_" + strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
	return "Every option can also be set with an environment variable, " + envPrefix + "_<OPTION> (eg " + envKey + "=" + value + "; lists are comma-separated), " +
		"or in a YAML, TOML, or JSON config file, keyed by option name (eg " + key + ": " + value + "). " +
		"The config file is the one given by --" + fileFlag + ", else " + defaultPathDisplay(name) + " if it exists. " +
		"Flags take precedence over environment variables, which take precedence over the config file."
}

// Load makes v, which has flags bound, also read environment variables named envPrefix_OPTION, and the config file.
// The config file is the one given by --config-file (or its environment variable), else name's default file if one exists.
// It's an error for the config file to have keys that aren't flags.
func Load(v *viper.Viper, flags *pflag.FlagSet, envPrefix, name string) error {
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	path := v.GetString(fileFlag)
	if !v.IsSet(fileFlag) {
		var err error
		if path, err = findDefault(name); err != nil {
			return err
		}
	}
	if path == "" {
		return nil
	}

	v.SetConfigFile(path)
	if err := v.ReadInConfig(); err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}
	for _, key := range v.AllKeys() {
		if flags.Lookup(key) == nil {
			return fmt.Errorf("unknown option %q in config file %s", key, path)
		}
	}
	return nil
}

// findDefault returns the path of name's default config file, or "" if there isn't one
func findDefault(name string) (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", nil // eg $HOME unset: there's nowhere to look
	}
	var found []string
	for _, ext := range exts {
		path := filepath.Join(dir, build.Name, name+"."+ext)
		_, err := os.Stat(path)
		switch {
		case err == nil:
			found = append(found, path)
		case !errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("reading config file: %w", err)
		}
	}
	if len(found) > 1 {
		return "", fmt.Errorf("more than one config file: %s", strings.Join(found, ", "))
	}
	if len(found) == 1 {
		return found[0], nil
	}
	return "", nil
}
