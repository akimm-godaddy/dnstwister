package tools

import (
	"testing"

	"github.com/akimm-godaddy/dnstwister/dnstwistergo/core"
)

func TestTryParseDomainFromHex(t *testing.T) {
	tests := []struct {
		name     string
		hexInput string
		wantNil  bool
		wantDomain string
	}{
		{
			name:       "valid hex encoded domain",
			hexInput:   "6578616d706c652e636f6d",
			wantNil:    false,
			wantDomain: "example.com",
		},
		{
			name:     "invalid hex",
			hexInput: "zzz",
			wantNil:  true,
		},
		{
			name:     "empty string",
			hexInput: "",
			wantNil:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TryParseDomainFromHex(tt.hexInput)
			if (result == nil) != tt.wantNil {
				t.Errorf("TryParseDomainFromHex() nil = %v, wantNil %v", result == nil, tt.wantNil)
				return
			}
			if !tt.wantNil && result.ToASCII() != tt.wantDomain {
				t.Errorf("TryParseDomainFromHex() = %v, want %v", result.ToASCII(), tt.wantDomain)
			}
		})
	}
}

func TestCleanUpSearchTerm(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "http prefix",
			input: "http://example.com",
			want:  "example.com",
		},
		{
			name:  "https prefix",
			input: "https://example.com",
			want:  "example.com",
		},
		{
			name:  "trailing slash",
			input: "example.com/",
			want:  "example.com",
		},
		{
			name:  "https and trailing slash",
			input: "https://example.com/",
			want:  "example.com",
		},
		{
			name:  "plain domain",
			input: "example.com",
			want:  "example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := CleanUpSearchTerm(tt.input)
			if result == nil {
				t.Errorf("CleanUpSearchTerm() returned nil")
				return
			}
			if result.ToASCII() != tt.want {
				t.Errorf("CleanUpSearchTerm() = %v, want %v", result.ToASCII(), tt.want)
			}
		})
	}
}

func TestSuggestDomain(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantEmpty  bool
	}{
		{
			name:      "comma separated",
			input:     "example,com",
			wantEmpty: false,
		},
		{
			name:      "space separated with tld",
			input:     "example com",
			wantEmpty: false,
		},
		{
			name:      "single word",
			input:     "example",
			wantEmpty: false,
		},
		{
			name:      "too many terms",
			input:     "one two three four",
			wantEmpty: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SuggestDomain(tt.input)
			if (result == "") != tt.wantEmpty {
				t.Errorf("SuggestDomain() empty = %v, wantEmpty %v", result == "", tt.wantEmpty)
			}
		})
	}
}

func TestRandomID(t *testing.T) {
	id1, err := RandomID(32)
	if err != nil {
		t.Fatalf("RandomID() error = %v", err)
	}

	if len(id1) != 64 {
		t.Errorf("RandomID(32) length = %d, want 64", len(id1))
	}

	id2, err := RandomID(32)
	if err != nil {
		t.Fatalf("RandomID() error = %v", err)
	}

	if id1 == id2 {
		t.Error("RandomID() generated duplicate IDs")
	}

	id3, err := RandomID(0)
	if err != nil {
		t.Fatalf("RandomID(0) error = %v", err)
	}
	if len(id3) != 64 {
		t.Errorf("RandomID(0) should default to 32 bytes (64 hex chars), got %d", len(id3))
	}
}

func TestResolve(t *testing.T) {
	domain, err := core.NewDomain("google.com")
	if err != nil {
		t.Fatalf("NewDomain() error = %v", err)
	}

	result := Resolve(domain)
	if result.IP == "" && !result.Error {
		t.Skip("DNS resolution failed, skipping test")
	}

	if result.IP != "" && result.IP == "127.0.0.1" {
		t.Error("Resolve() returned localhost, which should be filtered")
	}

	invalidDomain, _ := core.NewDomain("thisdoesnotexistatall123456789.com")
	result2 := Resolve(invalidDomain)
	if result2.IP != "" && !result2.Error {
		t.Log("Expected no IP for non-existent domain")
	}
}
