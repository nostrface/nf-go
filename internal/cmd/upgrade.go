package cmd

import (
	"context"
	"os"
	"runtime"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/update"
)

func init() {
	cli.Hooks["version"] = runVersion
	cli.Hooks["upgrade"] = runUpgrade
	cli.Hooks["update"] = runUpgrade
}

func runVersion(_ *cli.ParsedArgs) (int, error) {
	return 0, writeJSON(os.Stdout, struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
		Flavor  string `json:"flavor"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
	}{
		OK:      true,
		Version: cli.Version,
		Flavor:  cli.Flavor,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	})
}

func runUpgrade(a *cli.ParsedArgs) (int, error) {
	res, err := update.Upgrade(context.Background(), update.UpgradeOptions{
		CurrentVersion: cli.Version,
		Flavor:         cli.Flavor,
		TargetVersion:  cli.Flag(a, "version"),
		Force:          cli.HasFlag(a, "force"),
		CheckOnly:      cli.HasFlag(a, "check"),
		Stderr:         os.Stderr,
	})
	if err != nil {
		return 0, err
	}
	return 0, writeJSON(os.Stdout, res)
}
