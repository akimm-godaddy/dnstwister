package tools

import (
	"bufio"
	"os"
	"strings"
)

var TLDS map[string]bool

const DBPath = "dnstwistergo/dnstwist/database/effective_tld_names.dat"

func init() {
	TLDS = make(map[string]bool)
	loadTLDs()
}

func loadTLDs() error {
	if _, err := os.Stat(DBPath); os.IsNotExist(err) {
		panic("TLD database is required!")
	}

	file, err := os.Open(DBPath)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if validTLD(line) {
			TLDS[strings.TrimSpace(line)] = true
		}
	}

	return scanner.Err()
}

func validTLD(line string) bool {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "*") || line == "" {
		return false
	}
	return true
}

func IsTLD(tld string) bool {
	return TLDS[tld]
}
