package dnstwist

import (
	"testing"
)

func TestBitsquatting(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.bitsquatting()
	if len(results) == 0 {
		t.Error("Expected bitsquatting results, got none")
	}

	found := false
	for _, r := range results {
		if r == "eyample" || r == "axample" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected to find bitsquatting variations like 'eyample' or 'axample'")
	}
}

func TestHomoglyph(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.homoglyph()
	if len(results) == 0 {
		t.Error("Expected homoglyph results, got none")
	}
}

func TestHyphenation(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.hyphenation()
	if len(results) == 0 {
		t.Error("Expected hyphenation results, got none")
	}

	expected := "e-xample"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in hyphenation results", expected)
	}
}

func TestInsertion(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.insertion()
	if len(results) == 0 {
		t.Error("Expected insertion results, got none")
	}
}

func TestOmission(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.omission()
	if len(results) == 0 {
		t.Error("Expected omission results, got none")
	}

	expected := "exmple"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in omission results", expected)
	}
}

func TestRepetition(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.repetition()
	if len(results) == 0 {
		t.Error("Expected repetition results, got none")
	}

	expected := "eexample"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in repetition results", expected)
	}
}

func TestReplacement(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.replacement()
	if len(results) == 0 {
		t.Error("Expected replacement results, got none")
	}
}

func TestSubdomain(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.subdomain()
	if len(results) == 0 {
		t.Error("Expected subdomain results, got none")
	}

	expected := "e.xample"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in subdomain results", expected)
	}
}

func TestTransposition(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.transposition()
	if len(results) == 0 {
		t.Error("Expected transposition results, got none")
	}

	expected := "xeample"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in transposition results", expected)
	}
}

func TestVowelSwap(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.vowelSwap()
	if len(results) == 0 {
		t.Error("Expected vowel swap results, got none")
	}

	expected := "ixample"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in vowel swap results", expected)
	}
}

func TestAddition(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.addition()
	if len(results) != 26 {
		t.Errorf("Expected 26 addition results, got %d", len(results))
	}

	expected := "examplea"
	found := false
	for _, r := range results {
		if r == expected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected to find '%s' in addition results", expected)
	}
}

func TestFuzz(t *testing.T) {
	fuzzer, err := NewDomainFuzzer("example.com", "../dnstwister/dnstwist/database/effective_tld_names.dat")
	if err != nil {
		t.Fatalf("Failed to create fuzzer: %v", err)
	}

	results := fuzzer.Fuzz()
	if len(results) == 0 {
		t.Error("Expected fuzz results, got none")
	}

	foundOriginal := false
	for _, r := range results {
		if r.Fuzzer == "Original*" && r.DomainName == "example.com" {
			foundOriginal = true
			break
		}
	}
	if !foundOriginal {
		t.Error("Expected to find original domain in fuzz results")
	}
}

func TestDomainTLDSplit(t *testing.T) {
	tests := []struct {
		input      string
		wantDomain string
		wantTLD    string
	}{
		{"example.com", "example", "com"},
		{"test.example.com", "test.example", "com"},
		{"subdomain.example.co.uk", "subdomain.example", "co.uk"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			domain, tld := splitDomainTLD(tt.input, "../dnstwister/dnstwist/database/effective_tld_names.dat")
			if domain != tt.wantDomain {
				t.Errorf("splitDomainTLD(%q) domain = %q, want %q", tt.input, domain, tt.wantDomain)
			}
			if tld != tt.wantTLD {
				t.Errorf("splitDomainTLD(%q) tld = %q, want %q", tt.input, tld, tt.wantTLD)
			}
		})
	}
}
