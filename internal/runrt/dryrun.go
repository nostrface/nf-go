package runrt

import "encoding/json"

// DryRunOutput is the dry-run JSON document shape emitted by `nf run
// --dry-run` (run.ts:556-570, spec §5):
//
//	{ok:true, dryRun:true, modelId, infoHash, modelDir, cached, verified,
//	 formatKind, runtime, command, endpoint, installHints[]}
type DryRunOutput struct {
	OK           bool        `json:"ok"`
	DryRun       bool        `json:"dryRun"`
	ModelID      string      `json:"modelId"`
	InfoHash     string      `json:"infoHash"`
	ModelDir     string      `json:"modelDir"`
	Cached       bool        `json:"cached"`
	Verified     bool        `json:"verified"`
	FormatKind   FormatKind  `json:"formatKind"`
	Runtime      RuntimeName `json:"runtime"`
	Command      []string    `json:"command"`
	Endpoint     *string     `json:"endpoint"`
	InstallHints []string    `json:"installHints"`
}

// NewDryRunOutput builds the dry-run document for a planned runtime.
// The plan may be nil (no runtime found): command and endpoint are then
// null and installHints carry the hints. cached/verified mirror the
// cache-verification state.
func NewDryRunOutput(ev ModelEvent, modelDir string, res PlanResult, cached bool) *DryRunOutput {
	out := &DryRunOutput{
		OK:           true,
		DryRun:       true,
		ModelID:      ev.ModelID,
		InfoHash:     ev.InfoHashHex,
		ModelDir:     modelDir,
		Cached:       cached,
		Verified:     cached,
		FormatKind:   res.Kind,
		InstallHints: res.InstallHints,
	}
	if res.Plan != nil {
		runtime := res.Plan.Runtime
		out.Runtime = runtime
		cmd := append([]string{res.Plan.Bin}, res.Plan.Args...)
		out.Command = cmd
		if res.Plan.Endpoint != "" {
			ep := res.Plan.Endpoint
			out.Endpoint = &ep
		}
	}
	if out.InstallHints == nil {
		out.InstallHints = []string{}
	}
	return out
}

// DryRunJSON marshals the dry-run document as pretty-printed JSON with a
// trailing newline (JSON.stringify(x, null, 2) + "\n" per spec §5).
func DryRunJSON(out *DryRunOutput) ([]byte, error) {
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EndpointForPlan returns the OpenAI-compatible endpoint URL for a plan,
// or "" when the runtime is interactive (llama-cli, ollama).
func EndpointForPlan(plan *RuntimePlan) string {
	if plan == nil {
		return ""
	}
	return plan.Endpoint
}
