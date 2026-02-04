package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/akimm-godaddy/dnstwister/dnstwistergo/core"
	"github.com/akimm-godaddy/dnstwister/dnstwistergo/dnstwist"
)

var resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{
			Timeout: 500 * time.Millisecond,
		}
		return d.Dial(network, address)
	},
}

func TryParseDomainFromHex(hexEncodedASCIIDomain string) *core.Domain {
	asciiBytes, err := hex.DecodeString(hexEncodedASCIIDomain)
	if err != nil {
		return nil
	}

	asciiDomainText := string(asciiBytes)
	return core.TryParse(asciiDomainText)
}

func FuzzyDomains(domain *core.Domain, tldDatabasePath string) ([]dnstwist.FuzzyDomain, error) {
	fuzzer, err := dnstwist.NewDomainFuzzer(domain.ToUnicode(), tldDatabasePath)
	if err != nil {
		return nil, err
	}

	return fuzzer.Fuzz(), nil
}

type AnalysisResult struct {
	FuzzyDomains []map[string]string `json:"fuzzy_domains"`
}

func Analyse(domain *core.Domain, tldDatabasePath string) (*core.Domain, *AnalysisResult, error) {
	data := &AnalysisResult{
		FuzzyDomains: []map[string]string{},
	}

	results, err := FuzzyDomains(domain, tldDatabasePath)
	if err != nil {
		return domain, data, err
	}

	for _, result := range results {
		d, err := core.NewDomain(result.DomainName)
		if err != nil {
			continue
		}
		data.FuzzyDomains = append(data.FuzzyDomains, map[string]string{
			"fuzzer":      result.Fuzzer,
			"domain-name": result.DomainName,
			"hex":         d.ToHex(),
		})
	}

	return domain, data, nil
}

func CleanUpSearchTerm(searchTerm string) *core.Domain {
	re := regexp.MustCompile(`(?i)(^http(s)?://)|(/$)`)
	cleaned := re.ReplaceAllString(searchTerm, "")
	return core.TryParse(cleaned)
}

func SuggestDomain(searchDomain string) string {
	searchTerms := strings.Fields(searchDomain)

	if len(searchTerms) == 1 {
		re := regexp.MustCompile(`[,/-]`)
		candidate := re.ReplaceAllString(searchTerms[0], ".")
		if core.TryParse(candidate) != nil {
			return candidate
		}
	}

	if len(searchTerms) == 2 && IsTLD(searchTerms[1]) {
		candidate := strings.Join(searchTerms, ".")
		if core.TryParse(candidate) != nil {
			return candidate
		}
	}

	joiners := []string{"", "-"}
	tlds := []string{"com"}
	var suggestions []string

	if len(searchTerms) > 2 {
		return ""
	}

	filteredTerms := []string{}
	for _, term := range searchTerms {
		if len(term) < 30 {
			re := regexp.MustCompile(`[^a-zA-Z0-9\-]`)
			cleaned := re.ReplaceAllString(term, "")
			if cleaned != "" {
				filteredTerms = append(filteredTerms, cleaned)
			}
		}
	}

	for _, joiner := range joiners {
		suggestions = append(suggestions, strings.Join(filteredTerms, joiner))
	}

	var suggestedDomains []string
	for _, tld := range tlds {
		for _, s := range suggestions {
			suggestedDomains = append(suggestedDomains, strings.ToLower(s)+"."+tld)
		}
	}

	seen := make(map[string]bool)
	uniqueDomains := []string{}
	for _, d := range suggestedDomains {
		if !seen[d] {
			seen[d] = true
			uniqueDomains = append(uniqueDomains, d)
		}
	}

	validSuggestions := []string{}
	for _, d := range uniqueDomains {
		if core.TryParse(d) != nil {
			validSuggestions = append(validSuggestions, d)
		}
	}

	if len(validSuggestions) == 0 {
		return ""
	}

	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(validSuggestions))))
	return validSuggestions[n.Int64()]
}

type ResolveResult struct {
	IP    string
	Error bool
}

func Resolve(domain *core.Domain) ResolveResult {
	idnaDomain := domain.ToASCII()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	ips, err := resolver.LookupIP(ctx, "ip4", idnaDomain)
	if err == nil && len(ips) > 0 {
		ipStr := ips[0].String()
		if ipStr != "127.0.0.1" {
			return ResolveResult{IP: ipStr, Error: false}
		}
	}

	ips2, err := net.LookupIP(idnaDomain)
	if err == nil && len(ips2) > 0 {
		ipStr := ips2[0].String()
		if ipStr != "127.0.0.1" {
			return ResolveResult{IP: ipStr, Error: false}
		}
	}

	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return ResolveResult{IP: "", Error: false}
		}
	}

	return ResolveResult{IP: "", Error: true}
}

func RandomID(nBytes int) (string, error) {
	if nBytes <= 0 {
		nBytes = 32
	}

	bytes := make([]byte, nBytes)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	return hex.EncodeToString(bytes), nil
}
