// Config follows the XDG Base Directory specification and is stored under
// $XDG_CONFIG_HOME/retyc (typically ~/.config/retyc on Linux).
// Override the directory with RETYC_CONFIG_DIR.

package cliconfig

import (
	"os"
	"path/filepath"

	"github.com/retyc/retyc-cli/core/config"
)

// defaultAPIBaseURL is the default REST API base URL.
const defaultAPIBaseURL = "https://api.retyc.com"

// configDir returns the config directory.
func configDir() (string, error) {
	if dir := config.DirOverride(); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(base, "retyc"), nil
}
