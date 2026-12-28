package antire

import "testing"

func TestSetPolicyKeepsDefaultsAndCopies(t *testing.T) {
	defer policyMu.Store(nil)

	p := map[Severity]Action{SevInfo: ActNone}
	SetPolicy(p)
	p[SevCritical] = ActNone

	got := getPolicy()
	if got[SevInfo] != ActNone {
		t.Errorf("SevInfo = %d, want override ActNone", got[SevInfo])
	}
	if got[SevCritical] != ActExit {
		t.Errorf("SevCritical = %d, want default ActExit", got[SevCritical])
	}
}
