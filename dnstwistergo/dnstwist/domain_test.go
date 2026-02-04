package dnstwist

import (
	"testing"
)

func TestNewDomain(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantErr   bool
		wantASCII string
	}{
		{
			name:      "simple domain",
			input:     "example.com",
			wantErr:   false,
			wantASCII: "example.com",
		},
		{
			name:      "unicode domain",
			input:     "münchen.de",
			wantErr:   false,
			wantASCII: "xn--mnchen-3ya.de",
		},
		{
			name:      "subdomain",
			input:     "www.example.com",
			wantErr:   false,
			wantASCII: "www.example.com",
		},
		{
			name:    "invalid domain - no TLD",
			input:   "example",
			wantErr: true,
		},
		{
			name:    "invalid domain - empty",
			input:   "",
			wantErr: true,
		},
		{
			name:    "invalid domain - too long",
			input:   string(make([]byte, 300)) + ".com",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := NewDomain(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewDomain() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && d.ToASCII() != tt.wantASCII {
				t.Errorf("NewDomain().ToASCII() = %v, want %v", d.ToASCII(), tt.wantASCII)
			}
		})
	}
}

func TestDomainToHex(t *testing.T) {
	d, err := NewDomain("example.com")
	if err != nil {
		t.Fatalf("NewDomain() error = %v", err)
	}

	hex := d.ToHex()
	expected := "6578616d706c652e636f6d"
	if hex != expected {
		t.Errorf("ToHex() = %v, want %v", hex, expected)
	}
}

func TestDomainEqual(t *testing.T) {
	d1, _ := NewDomain("example.com")
	d2, _ := NewDomain("example.com")
	d3, _ := NewDomain("test.com")

	if !d1.Equal(d2) {
		t.Error("Expected d1 to equal d2")
	}

	if d1.Equal(d3) {
		t.Error("Expected d1 to not equal d3")
	}

	if d1.Equal(nil) {
		t.Error("Expected d1 to not equal nil")
	}
}

func TestDomainString(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "ASCII domain",
			input:    "example.com",
			expected: "example.com",
		},
		{
			name:     "Unicode domain",
			input:    "münchen.de",
			expected: "münchen.de (xn--mnchen-3ya.de)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := NewDomain(tt.input)
			if err != nil {
				t.Fatalf("NewDomain() error = %v", err)
			}
			if d.String() != tt.expected {
				t.Errorf("String() = %v, want %v", d.String(), tt.expected)
			}
		})
	}
}

func TestTryParse(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantNil bool
	}{
		{
			name:    "valid domain",
			input:   "example.com",
			wantNil: false,
		},
		{
			name:    "invalid domain",
			input:   "invalid",
			wantNil: true,
		},
		{
			name:    "empty string",
			input:   "",
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := TryParse(tt.input)
			if (d == nil) != tt.wantNil {
				t.Errorf("TryParse() returned nil = %v, wantNil %v", d == nil, tt.wantNil)
			}
		})
	}
}
