package core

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
	validDomainRE    = regexp.MustCompile(`(?i)^(?=^.{4,253}$)((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?)$`)
)

type Domain struct {
	unicode string
	ascii   string
}

func NewDomain(domain interface{}) (*Domain, error) {
	unicodeDomain, err := tryParseToUnicodeDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDomain, domain)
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

func TryParse(domain interface{}) *Domain {
	unicodeDomain, err := tryParseToUnicodeDomain(domain)
	if err != nil {
		return nil
	}
	d, _ := NewDomain(unicodeDomain)
	return d
}

func tryParseToUnicodeDomain(domain interface{}) (string, error) {
	var domainStr string

	switch v := domain.(type) {
	case *Domain:
		return v.ToUnicode(), nil
	case string:
		domainStr = v
	case []byte:
		domainStr = string(v)
	default:
		return "", ErrInvalidDomain
	}

	domainStr = strings.TrimSpace(domainStr)
	if domainStr == "" {
		return "", ErrInvalidDomain
	}

	unicodeDomain, err := idna.ToUnicode(domainStr)
	if err == nil && unicodeDomain != domainStr {
		domainStr = unicodeDomain
	}

	if len(domainStr) > 255 {
		return "", ErrInvalidDomain
	}

	asciiVersion, err := idna.ToASCII(domainStr)
	if err != nil {
		return "", err
	}

	if !validDomainRE.MatchString(asciiVersion) {
		return "", ErrInvalidDomain
	}

	return domainStr, nil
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

func (d *Domain) Equal(other interface{}) bool {
	otherDomain, err := tryParseToUnicodeDomain(other)
	if err != nil {
		return false
	}

	otherD, err := NewDomain(otherDomain)
	if err != nil {
		return false
	}

	return d.ascii == otherD.ascii
}

func (d *Domain) Hash() int {
	h := 0
	for _, c := range d.unicode {
		h = 31*h + int(c)
	}
	return h
}

type InvalidDomainException struct {
	message string
}

func (e *InvalidDomainException) Error() string {
	return e.message
}
