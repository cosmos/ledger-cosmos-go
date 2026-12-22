package ledger_cosmos_go

import "testing"

func TestValidateHRPRejectsEmpty(t *testing.T) {
	if err := validateHRP(""); err == nil {
		t.Fatalf("validateHRP(\"\") returned nil, want error for empty HRP")
	}
	if err := validateHRP("cosmos"); err != nil {
		t.Fatalf("validateHRP(\"cosmos\") returned unexpected error: %v", err)
	}
}
