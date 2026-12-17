package cmd

import "github.com/spf13/cobra"

// Retain the old command line while routing it through Nylon IPC.
func init() {
	c := &cobra.Command{Use: "inspect <interface>", Aliases: []string{"i"}, Args: cobra.ExactArgs(1), Short: "Inspect node status or stream trace events", GroupID: "ny", RunE: func(c *cobra.Command, args []string) error {
		target := statusCmd
		if trace, _ := c.Flags().GetBool("trace"); trace {
			target = traceCmd
		}
		if err := target.Flags().Set("interface", args[0]); err != nil {
			return err
		}
		target.Run(target, nil)
		return nil
	}}
	c.Flags().BoolP("trace", "t", false, "Stream routing trace")
	rootCmd.AddCommand(c)
}
