package dnstwist

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
)

type FuzzyDomain struct {
	Fuzzer     string
	DomainName string
}

type DomainFuzzer struct {
	domain    string
	tld       string
	domains   []FuzzyDomain
	keyboards []map[rune]string
	glyphs    map[rune][]rune
	tldDB     map[string][]string
}

func NewDomainFuzzer(domain string, tldDatabasePath string) (*DomainFuzzer, error) {
	domainPart, tldPart := splitDomainTLD(domain, tldDatabasePath)

	qwerty := map[rune]string{
		'1': "2q", '2': "3wq1", '3': "4ew2", '4': "5re3", '5': "6tr4", '6': "7yt5", '7': "8uy6", '8': "9iu7", '9': "0oi8", '0': "po9",
		'q': "12wa", 'w': "3esaq2", 'e': "4rdsw3", 'r': "5tfde4", 't': "6ygfr5", 'y': "7uhgt6", 'u': "8ijhy7", 'i': "9okju8", 'o': "0plki9", 'p': "lo0",
		'a': "qwsz", 's': "edxzaw", 'd': "rfcxse", 'f': "tgvcdr", 'g': "yhbvft", 'h': "ujnbgy", 'j': "ikmnhu", 'k': "olmji", 'l': "kop",
		'z': "asx", 'x': "zsdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn", 'n': "bhjm", 'm': "njk",
	}

	qwertz := map[rune]string{
		'1': "2q", '2': "3wq1", '3': "4ew2", '4': "5re3", '5': "6tr4", '6': "7zt5", '7': "8uz6", '8': "9iu7", '9': "0oi8", '0': "po9",
		'q': "12wa", 'w': "3esaq2", 'e': "4rdsw3", 'r': "5tfde4", 't': "6zgfr5", 'z': "7uhgt6", 'u': "8ijhz7", 'i': "9okju8", 'o': "0plki9", 'p': "lo0",
		'a': "qwsy", 's': "edxyaw", 'd': "rfcxse", 'f': "tgvcdr", 'g': "zhbvft", 'h': "ujnbgz", 'j': "ikmnhu", 'k': "olmji", 'l': "kop",
		'y': "asx", 'x': "ysdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn", 'n': "bhjm", 'm': "njk",
	}

	azerty := map[rune]string{
		'1': "2a", '2': "3za1", '3': "4ez2", '4': "5re3", '5': "6tr4", '6': "7yt5", '7': "8uy6", '8': "9iu7", '9': "0oi8", '0': "po9",
		'a': "2zq1", 'z': "3esqa2", 'e': "4rdsz3", 'r': "5tfde4", 't': "6ygfr5", 'y': "7uhgt6", 'u': "8ijhy7", 'i': "9okju8", 'o': "0plki9", 'p': "lo0m",
		'q': "zswa", 's': "edxwqz", 'd': "rfcxse", 'f': "tgvcdr", 'g': "yhbvft", 'h': "ujnbgy", 'j': "iknhu", 'k': "olji", 'l': "kopm", 'm': "lp",
		'w': "sxq", 'x': "wsdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn", 'n': "bhj",
	}

	glyphs := map[rune][]rune{
		'a': []rune("àáâãäåɑạǎăȧą"),
		'b': []rune("dʙɓḃḅḇ"),
		'c': []rune("eƈċćçčĉ"),
		'd': []rune("bɗđďɖḑḋḍḏḓ"),
		'e': []rune("céèêëēĕěėẹęȩɇḛ"),
		'f': []rune("ƒḟ"),
		'g': []rune("qɢɡġğǵģĝǧǥ"),
		'h': []rune("ĥȟħɦḧḩⱨḣḥḫẖ"),
		'i': []rune("1líìïıɩǐĭỉịɨȋī"),
		'j': []rune("ʝɉ"),
		'k': []rune("ḳḵⱪķ"),
		'l': []rune("1iɫł"),
		'm': []rune("nṁṃᴍɱḿ"),
		'n': []rune("mrńṅṇṉñņǹňꞑ"),
		'o': []rune("0ȯọỏơóö"),
		'p': []rune("ƿƥṕṗ"),
		'q': []rune("gʠ"),
		'r': []rune("ʀɼɽŕŗřɍɾȓȑṙṛṟ"),
		's': []rune("ʂśṣṡșŝš"),
		't': []rune("ţŧțƫ"),
		'u': []rune("ᴜǔŭüʉùúûũūųưůűȕȗụ"),
		'v': []rune("ṿⱱᶌṽⱴ"),
		'w': []rune("ŵẁẃẅⱳẇẉẘ"),
		'x': []rune(""),
		'y': []rune("ʏýÿŷƴȳɏỿẏỵ"),
		'z': []rune("ʐżźᴢƶẓẕⱬ"),
	}

	tldDB, err := loadTLDDatabase(tldDatabasePath)
	if err != nil {
		return nil, fmt.Errorf("failed to load TLD database: %w", err)
	}

	return &DomainFuzzer{
		domain:    domainPart,
		tld:       tldPart,
		domains:   []FuzzyDomain{},
		keyboards: []map[rune]string{qwerty, qwertz, azerty},
		glyphs:    glyphs,
		tldDB:     tldDB,
	}, nil
}

func loadTLDDatabase(path string) (map[string][]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	ccTLD := make(map[string][]string)
	reTLD := regexp.MustCompile(`(?i)^[a-z]{2,4}\.[a-z]{2}$`)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if reTLD.MatchString(line) {
			parts := strings.Split(line, ".")
			if len(parts) == 2 {
				sld, tld := parts[0], parts[1]
				ccTLD[tld] = append(ccTLD[tld], sld)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return ccTLD, nil
}

func splitDomainTLD(domain string, tldDatabasePath string) (string, string) {
	parts := strings.Split(domain, ".")

	if len(parts) == 2 {
		return parts[0], parts[1]
	}

	if len(parts) >= 3 {
		tldDB, err := loadTLDDatabase(tldDatabasePath)
		if err == nil {
			tld := parts[len(parts)-1]
			sld := parts[len(parts)-2]
			if slds, ok := tldDB[tld]; ok {
				for _, s := range slds {
					if s == sld {
						return strings.Join(parts[:len(parts)-2], "."), sld + "." + tld
					}
				}
			}
		}

		return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1]
	}

	return domain, ""
}

func (df *DomainFuzzer) filterDomains() {
	seen := make(map[string]bool)
	filtered := []FuzzyDomain{}

	for _, d := range df.domains {
		domObj := TryParse(d.DomainName)
		if domObj == nil {
			continue
		}

		unicode := domObj.ToUnicode()
		if seen[unicode] {
			continue
		}
		seen[unicode] = true
		filtered = append(filtered, d)
	}

	df.domains = filtered
}

func (df *DomainFuzzer) bitsquatting() []string {
	result := []string{}
	masks := []byte{1, 2, 4, 8, 16, 32, 64, 128}

	domainRunes := []rune(df.domain)
	for i := 0; i < len(domainRunes); i++ {
		c := domainRunes[i]
		if c > 255 {
			continue
		}

		for _, mask := range masks {
			b := rune(byte(c) ^ mask)
			o := byte(b)
			if (o >= 48 && o <= 57) || (o >= 97 && o <= 122) || o == 45 {
				result = append(result, string(domainRunes[:i])+string(b)+string(domainRunes[i+1:]))
			}
		}
	}

	return result
}

func (df *DomainFuzzer) homoglyph() []string {
	result := make(map[string]bool)
	domainRunes := []rune(df.domain)
	maxResults := 1000

	for ws := 0; ws < len(domainRunes); ws++ {
		for i := 0; i <= len(domainRunes)-ws; i++ {
			win := domainRunes[i : i+ws]

			for j := 0; j < ws; j++ {
				c := win[j]
				if glyphs, ok := df.glyphs[c]; ok {
					for _, g := range glyphs {
						newWin := make([]rune, len(win))
						copy(newWin, win)
						newWin[j] = g
						newDomain := string(domainRunes[:i]) + string(newWin) + string(domainRunes[i+ws:])
						result[newDomain] = true

						if len(result) >= maxResults {
							resultSlice := make([]string, 0, len(result))
							for k := range result {
								resultSlice = append(resultSlice, k)
							}
							return resultSlice
						}
					}
				}
			}
		}
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) hyphenation() []string {
	result := []string{}
	domainRunes := []rune(df.domain)

	for i := 1; i < len(domainRunes); i++ {
		result = append(result, string(domainRunes[:i])+"-"+string(domainRunes[i:]))
	}

	return result
}

func (df *DomainFuzzer) insertion() []string {
	result := make(map[string]bool)
	domainRunes := []rune(df.domain)

	for i := 1; i < len(domainRunes); i++ {
		for _, keys := range df.keyboards {
			if chars, ok := keys[domainRunes[i]]; ok {
				for _, c := range chars {
					result[string(domainRunes[:i])+string(c)+string(domainRunes[i:])] = true
					result[string(domainRunes[:i])+string(domainRunes[i])+string(c)+string(domainRunes[i+1:])] = true
				}
			}
		}
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) omission() []string {
	result := make(map[string]bool)
	domainRunes := []rune(df.domain)

	for i := 0; i < len(domainRunes); i++ {
		result[string(domainRunes[:i])+string(domainRunes[i+1:])] = true
	}

	n := ""
	var lastChar rune
	for i, char := range df.domain {
		if i == 0 || char != lastChar {
			n += string(char)
		}
		lastChar = char
	}
	if n != df.domain {
		result[n] = true
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) repetition() []string {
	result := make(map[string]bool)
	domainRunes := []rune(df.domain)

	for i := 0; i < len(domainRunes); i++ {
		if unicode.IsLetter(domainRunes[i]) {
			result[string(domainRunes[:i])+string(domainRunes[i])+string(domainRunes[i])+string(domainRunes[i+1:])] = true
		}
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) replacement() []string {
	result := make(map[string]bool)
	domainRunes := []rune(df.domain)

	for i := 0; i < len(domainRunes); i++ {
		for _, keys := range df.keyboards {
			if chars, ok := keys[domainRunes[i]]; ok {
				for _, c := range chars {
					result[string(domainRunes[:i])+string(c)+string(domainRunes[i+1:])] = true
				}
			}
		}
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) subdomain() []string {
	result := []string{}
	domainRunes := []rune(df.domain)

	for i := 1; i < len(domainRunes); i++ {
		if domainRunes[i] != '-' && domainRunes[i] != '.' && domainRunes[i-1] != '-' && domainRunes[i-1] != '.' {
			result = append(result, string(domainRunes[:i])+"."+string(domainRunes[i:]))
		}
	}

	return result
}

func (df *DomainFuzzer) transposition() []string {
	result := []string{}
	domainRunes := []rune(df.domain)

	for i := 0; i < len(domainRunes)-1; i++ {
		if domainRunes[i+1] != domainRunes[i] {
			result = append(result, string(domainRunes[:i])+string(domainRunes[i+1])+string(domainRunes[i])+string(domainRunes[i+2:]))
		}
	}

	return result
}

func (df *DomainFuzzer) vowelSwap() []string {
	result := make(map[string]bool)
	vowels := "aeiou"
	domainRunes := []rune(df.domain)

	for i := 0; i < len(domainRunes); i++ {
		if strings.ContainsRune(vowels, domainRunes[i]) {
			for _, vowel := range vowels {
				result[string(domainRunes[:i])+string(vowel)+string(domainRunes[i+1:])] = true
			}
		}
	}

	resultSlice := make([]string, 0, len(result))
	for k := range result {
		resultSlice = append(resultSlice, k)
	}
	return resultSlice
}

func (df *DomainFuzzer) addition() []string {
	result := []string{}

	for i := 'a'; i <= 'z'; i++ {
		result = append(result, df.domain+string(i))
	}

	return result
}

func (df *DomainFuzzer) otherTLDs() []string {
	tlds := []string{
		"com", "cn", "de", "net", "uk", "org", "co",
		"live", "buzz", "gq", "tk", "fit", "cf", "ga",
		"ml", "wang", "ru", "top", "info", "in", "br",
	}

	result := []string{}
	for _, tld := range tlds {
		result = append(result, df.domain+"."+tld)
	}

	return result
}

func (df *DomainFuzzer) Fuzz() []FuzzyDomain {
	df.domains = append(df.domains, FuzzyDomain{
		Fuzzer:     "Original*",
		DomainName: df.domain + "." + df.tld,
	})

	for _, d := range df.addition() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Addition", DomainName: d + "." + df.tld})
	}
	for _, d := range df.bitsquatting() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Bitsquatting", DomainName: d + "." + df.tld})
	}
	for _, d := range df.homoglyph() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Homoglyph", DomainName: d + "." + df.tld})
	}
	for _, d := range df.hyphenation() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Hyphenation", DomainName: d + "." + df.tld})
	}
	for _, d := range df.insertion() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Insertion", DomainName: d + "." + df.tld})
	}
	for _, d := range df.omission() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Omission", DomainName: d + "." + df.tld})
	}
	for _, d := range df.repetition() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Repetition", DomainName: d + "." + df.tld})
	}
	for _, d := range df.replacement() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Replacement", DomainName: d + "." + df.tld})
	}
	for _, d := range df.subdomain() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Subdomain", DomainName: d + "." + df.tld})
	}
	for _, d := range df.transposition() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Transposition", DomainName: d + "." + df.tld})
	}
	for _, d := range df.vowelSwap() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Vowel swap", DomainName: d + "." + df.tld})
	}

	if !strings.HasPrefix(df.domain, "www.") {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: "ww" + df.domain + "." + df.tld})
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: "www" + df.domain + "." + df.tld})
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: "www-" + df.domain + "." + df.tld})
	}
	if strings.Contains(df.tld, ".") {
		tldParts := strings.Split(df.tld, ".")
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: df.domain + "." + tldParts[len(tldParts)-1]})
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: df.domain + df.tld})
	}
	if !strings.Contains(df.tld, ".") {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: df.domain + df.tld + "." + df.tld})
	}
	if df.tld != "com" && !strings.Contains(df.tld, ".") {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Various", DomainName: df.domain + "-" + df.tld + ".com"})
	}

	for _, d := range df.otherTLDs() {
		df.domains = append(df.domains, FuzzyDomain{Fuzzer: "Other TLD", DomainName: d})
	}

	df.filterDomains()

	return df.domains
}
