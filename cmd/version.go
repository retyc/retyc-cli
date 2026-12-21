package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Version is set at build time via -ldflags.
var Version = "dev"

var versionCmd = &cobra.Command{
	Annotations: map[string]string{annotationOffline: "true"},
	Use:         "version",
	Short:       "Print the version number",
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonOutput {
			return printJSON(versionJSON{Version: Version})
		}
		fmt.Printf("retyc %s\n", Version)

		return nil
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
