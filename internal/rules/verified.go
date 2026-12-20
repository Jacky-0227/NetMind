package rules

import "netmind/internal/evidence"

type EvidenceWindow = evidence.Window

func Congested(capacityMbps, baselineMS, currentMS float64, upKbps []float64) bool {
	if capacityMbps <= 0 || baselineMS <= 0 || currentMS-baselineMS < 30 || len(upKbps) < 12 {
		return false
	}
	for _, v := range upKbps {
		if v <= capacityMbps*850 {
			return false
		}
	}
	return true
}
