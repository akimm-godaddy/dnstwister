package dnstwist

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

var (
	ErrInvalidDomain = errors.New("invalid domain")
	validDomainRE    = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.?$`)
)

type Domain struct {
	unicode string
	ascii   string
}

func NewDomain(domain string) (*Domain, error) {
	unicodeDomain, err := tryParseToUnicodeDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidDomain, domain)
	}

	asciiDomain, err := idna.ToASCII(unicodeDomain)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to convert to ASCII: %v", ErrInvalidDomain, err)
	}

	return &Domain{
		unicode: unicodeDomain,
		ascii:   asciiDomain,
	}, nil
}

func TryParse(domain string) *Domain {
	d, _ := NewDomain(domain)
	return d
}

func tryParseToUnicodeDomain(domain string) (string, error) {
	if len(domain) > 255 {
		return "", ErrInvalidDomain
	}

	domain = strings.TrimSpace(domain)
	if domain == "" {
		return "", ErrInvalidDomain
	}

	unicodeDomain, err := idna.ToUnicode(domain)
	if err == nil && unicodeDomain != domain {
		domain = unicodeDomain
	}

	asciiVersion, err := idna.ToASCII(domain)
	if err != nil {
		return "", err
	}

	if !validDomainRE.MatchString(asciiVersion) {
		return "", ErrInvalidDomain
	}

	if len(asciiVersion) > 253 {
		return "", ErrInvalidDomain
	}

	return domain, nil
}

func (d *Domain) ToUnicode() string {
	return d.unicode
}

func (d *Domain) ToASCII() string {
	return d.ascii
}

func (d *Domain) ToHex() string {
	return hex.EncodeToString([]byte(d.ascii))
}

func (d *Domain) String() string {
	if d.unicode == d.ascii {
		return d.unicode
	}
	return fmt.Sprintf("%s (%s)", d.unicode, d.ascii)
}

func (d *Domain) Equal(other *Domain) bool {
	if other == nil {
		return false
	}
	return d.ascii == other.ascii
}
