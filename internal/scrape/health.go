package scrape

// Health classes for swarm size (packages/core/src/health.ts).
const (
	HealthEndangered = "endangered"
	HealthVulnerable = "vulnerable"
	HealthImmortal   = "immortal"
)

// Lower bounds (inclusive) for each class above `endangered`.
const (
	thresholdVulnerable = 3
	thresholdImmortal   = 10
)

// ClassifyHealth classifies a swarm by seeders.
func ClassifyHealth(seeders int64) string {
	switch {
	case seeders >= thresholdImmortal:
		return HealthImmortal
	case seeders >= thresholdVulnerable:
		return HealthVulnerable
	default:
		return HealthEndangered
	}
}
