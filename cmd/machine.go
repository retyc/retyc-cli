// The `machine` command group (machine accounts).

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/service"
	"github.com/retyc/retyc-cli/core/ui"
	"github.com/retyc/retyc-cli/pkg/cliconfig"
)

// machineCmd groups the machine account commands. It must not carry a
// PersistentPreRun(E): cobra runs only the closest one, so it would mask the
// root hook (CA loading, tracing, concurrency).
var machineCmd = &cobra.Command{
	Use:   "machine",
	Short: "Machine accounts (servers, CI, clusters)",
}

// Flags of machine enroll. They are arguments of a one-shot command, not
// viper keys.
var (
	enrollOrg        string
	enrollOutputDir  string
	enrollName       string
	enrollClusterUID string
)

var machineEnrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Enroll this machine in an organization",
	Long: `Generate the keys of a machine account in --output-dir, ask to join the
organization and wait until an administrator approves the request in
Organization > Machines, after comparing the fingerprint shown here.

No login is needed. Existing keys in the directory are reused, never
regenerated. With --json, one JSON event per line is written on stdout
(pending, then approved, denied or expired); everything else goes to stderr.
Exit codes: 0 approved, 1 expired (run it again), 78 denied or misconfigured.`,
	Args: cobra.NoArgs,
	RunE: runMachineEnroll,
}

func init() {
	machineEnrollCmd.Flags().StringVar(&enrollOrg, "org", "", "organization ID (UUID)")
	machineEnrollCmd.Flags().StringVar(&enrollOutputDir, "output-dir", "",
		"directory receiving the keys and the machine configuration")
	machineEnrollCmd.Flags().StringVar(&enrollName, "name", "",
		"name shown to the administrators (default: the host name)")
	machineEnrollCmd.Flags().StringVar(&enrollClusterUID, "cluster-uid", "",
		"Kubernetes cluster identifier (UID of the kube-system namespace)")
	machineCmd.AddCommand(machineEnrollCmd)
	rootCmd.AddCommand(machineCmd)
}

// enrollFlags names the flag of each field of service.EnrollParams, for the
// errors of service.ValidateEnrollParams.
var enrollFlags = map[string]string{
	"OrganizationID": "--org",
	"Dir":            "--output-dir",
	"DisplayName":    "--name",
	"ClusterUID":     "--cluster-uid",
}

// enrollParams validates the flags before any network call.
func enrollParams(cmd *cobra.Command) (service.EnrollParams, error) {
	p := service.EnrollParams{OrganizationID: enrollOrg, Dir: enrollOutputDir, DisplayName: enrollName}
	if enrollClusterUID != "" {
		uid := enrollClusterUID
		p.ClusterUID = &uid
	}
	if !cmd.Flags().Changed("name") {
		host, err := service.DefaultMachineName()
		if err != nil {
			return p, fmt.Errorf("%w: cannot read the host name, pass --name: %w", config.ErrMachineConfig, err)
		}
		p.DisplayName = host
	}
	p, err := service.ValidateEnrollParams(p)
	if err != nil {
		return p, enrollFlagError(err)
	}

	return p, nil
}

// enrollFlagError renders an error of service.ValidateEnrollParams with the
// flag of its field.
func enrollFlagError(err error) error {
	if pe, ok := errors.AsType[*service.EnrollParamError](err); ok {
		if flag, ok := enrollFlags[pe.Field]; ok {
			return fmt.Errorf("%w: %s %s", config.ErrMachineConfig, flag, pe.Problem)
		}
	}

	return err
}

func runMachineEnroll(cmd *cobra.Command, _ []string) error {
	p, err := enrollParams(cmd)
	if err != nil {
		return err
	}
	cfg, err := cliconfig.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	// Anonymous: the machine has no token yet.
	client := api.New(cfg.API.BaseURL, cliUserAgent(), nil, insecure, apiRetry(cfg))

	return service.Enroll(cmd.Context(), client, p, emitEnrollEvent)
}

// emitEnrollEvent writes one event: a JSON line on stdout with --json, text
// on stderr otherwise.
func emitEnrollEvent(ev service.EnrollEvent) {
	if jsonOutput {
		if b, err := json.Marshal(newEnrollEventJSON(ev)); err == nil {
			fmt.Fprintln(os.Stdout, string(b))
		}

		return
	}
	switch ev.Kind {
	case service.EnrollPending:
		if ev.Fingerprint != "" {
			fmt.Fprintf(os.Stderr, "Fingerprint: %s\n", ev.Fingerprint)
		}
		if ev.ApprovalURI != "" {
			fmt.Fprintf(os.Stderr, "Approval: %s\n", ui.Escape(ev.ApprovalURI))
		}
		fmt.Fprintf(os.Stderr, "Waiting for approval in Organization > Machines (request expires %s)\n",
			ev.ExpiresAt.Local().Format("2006-01-02 15:04:05"))
	case service.EnrollApproved:
		fmt.Fprintf(os.Stderr, "Machine %s approved\n", ui.Escape(ev.MachineID))
	}
}
