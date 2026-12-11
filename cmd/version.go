package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/retyc/retyc-cli/pkg/cliconfig"
)

// Version is set at build time via -ldflags.
var Version = "dev"

var versionCmd = &cobra.Command{
	Annotations: map[string]string{annotationOffline: "true"},
	Use:         "version",
	Short:       "Print the version number",
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonOutput {
			return printJSON(versionJSON{Version: Version, BuildMode: cliconfig.BuildMode})
		}
		// Only a dev build is worth flagging: prod is the normal case.
		if cliconfig.BuildMode == "dev" {
			fmt.Printf("retyc %s (dev build)\n", Version)
		} else {
			fmt.Printf("retyc %s\n", Version)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
