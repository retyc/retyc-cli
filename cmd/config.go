package cmd

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/retyc/retyc-cli/pkg/cliconfig"
)

// secretKeys lists the configuration keys whose value must never be printed.
var secretKeys = map[string]bool{
	"admin.api_key": true,
	// The URL carries the password of the Redis.
	"cache.redis.url": true,
}

// maskedValue is what a set secret is displayed as.
const maskedValue = "••••••••"

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect the effective configuration",
}

var configPathCmd = &cobra.Command{
	Annotations: map[string]string{annotationOffline: "true"},
	Use:         "path",
	Short:       "Print the configuration file locations",
	RunE: func(cmd *cobra.Command, args []string) error {
		dir, err := cliconfig.Dir()
		if err != nil {
			return fmt.Errorf("resolving config directory: %w", err)
		}
		tokenFile, err := cliconfig.TokenPath()
		if err != nil {
			return fmt.Errorf("resolving token path: %w", err)
		}

		// configFileLoaded, not viper.ConfigFileUsed(): the latter reports the
		// path requested with --config even when reading it failed, and this
		// command is precisely what someone runs to find that out.
		configFile := configFileLoaded
		configErr := ""
		if configFileErr != nil {
			configErr = configFileErr.Error()
		}

		envFile, envErr := "", ""
		var envVars, envKept []string
		if envFileLoaded != nil {
			envFile, envVars, envKept = envFileLoaded.Path, envFileLoaded.Applied, envFileLoaded.Kept
		}
		if envFileErr != nil {
			envErr = envFileErr.Error()
		}

		if jsonOutput {
			return printJSON(configPathJSON{
				ConfigDir: dir, ConfigFile: configFile, ConfigFileError: configErr, TokenFile: tokenFile,
				EnvFile: envFile, EnvFileVariables: envVars, EnvFileKept: envKept, EnvFileError: envErr,
			})
		}

		switch {
		case envErr != "":
			envFile = "(none loaded: " + envErr + ")"
		case envFile == "":
			envFile = "(none)"
		}

		switch {
		case configErr != "":
			configFile = "(none loaded: " + configErr + ")"
		case configFile == "":
			configFile = "(none loaded)"
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintf(w, "config dir\t%s\n", dir)
		fmt.Fprintf(w, "config file\t%s\n", configFile)
		fmt.Fprintf(w, "token file\t%s\n", tokenFile)
		fmt.Fprintf(w, "env file\t%s\n", envFile)
		if len(envKept) > 0 {
			fmt.Fprintf(w, "env file, kept\t%s (already in the environment)\n", strings.Join(envKept, " "))
		}

		return w.Flush()
	},
}

var configShowCmd = &cobra.Command{
	Annotations: map[string]string{annotationOffline: "true"},
	Use:         "show",
	Short:       "Print the effective configuration values",
	Long: `Print the effective value of every configuration key.

Values come from the config file, the environment (RETYC_<KEY_WITH_UNDERSCORES>)
or the built-in defaults; viper does not report which one won, so only the
effective value is shown. Secrets are masked. Variables read from an
environment file (--env-file) count as environment.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// A value that viper can print but not unmarshal (keyring.ttl: abc)
		// breaks every other command with an opaque error. Surface it here,
		// on stderr, without hiding the listing someone came for.
		if _, err := cliconfig.Load(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: the configuration does not load:", err)
		}

		// The values an environment file brought are listed like any other
		// environment value, secrets masked. Which file, and which names, goes
		// to stderr: stdout keeps its one-key-per-line shape.
		if envFileLoaded != nil {
			fmt.Fprintf(os.Stderr, "environment file: %s (applied: %s)\n",
				envFileLoaded.Path, strings.Join(envFileLoaded.Applied, " "))
		}

		entries := configEntries()

		if jsonOutput {
			return printJSON(newItemsJSON(entries))
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		for _, e := range entries {
			fmt.Fprintf(w, "%s\t%s\n", e.Key, e.Value)
		}

		return w.Flush()
	},
}

// configEntries returns every configuration key with its effective value,
// sorted by key, secrets masked.
func configEntries() []configEntryJSON {
	keys := viper.AllKeys()
	sort.Strings(keys)

	entries := make([]configEntryJSON, 0, len(keys))
	for _, k := range keys {
		if hiddenConfigKey(k) {
			continue
		}
		value := effectiveValue(k)
		secret := secretKeys[k]
		if secret && value != "" {
			value = maskedValue
		}
		entries = append(entries, configEntryJSON{
			Key: k, Value: value, Secret: secret,
		})
	}

	return entries
}

// effectiveValue returns the value the running binary acts on for key.
//
// insecure is the one key a flag can override, and viper cannot see -k:
// setInsecureFromConfig has already merged the flag, the environment and the
// config file into the insecure variable. A prod build never gets here for
// that key (hiddenConfigKey).
func effectiveValue(key string) string {
	if key == "insecure" {
		return strconv.FormatBool(insecure)
	}
	// List keys (mount.metrics.labels) would render as "" through GetString:
	// []string from the environment, []any from a YAML list.
	switch viper.Get(key).(type) {
	case []string, []any:
		return strings.Join(viper.GetStringSlice(key), " ")
	}

	return viper.GetString(key)
}

func init() {
	configCmd.AddCommand(configPathCmd)
	configCmd.AddCommand(configShowCmd)
	rootCmd.AddCommand(configCmd)
}
