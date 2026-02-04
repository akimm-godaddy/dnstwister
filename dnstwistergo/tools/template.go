package tools

import (
	"github.com/akimm-godaddy/dnstwister/dnstwistergo/core"
)

func DomainRenderer(domainStr string) string {
	domain, err := core.NewDomain(domainStr)
	if err != nil {
		return domainStr
	}
	return domain.String()
}

func DomainEncoder(domainStr string) string {
	domain, err := core.NewDomain(domainStr)
	if err != nil {
		return ""
	}
	return domain.ToHex()
}
