# dnstwistergo

Go translation of the dnstwist Python library for domain fuzzing and typosquatting detection.

## Features

- **Domain Parsing**: Full IDNA support for international domain names
- **12 Fuzzing Algorithms**:
  - Bitsquatting
  - Homoglyph substitution
  - Hyphenation
  - Character insertion
  - Character omission
  - Character repetition
  - Keyboard character replacement
  - Subdomain injection
  - Character transposition
  - Vowel swapping
  - Character addition
  - TLD variations

## Installation

```bash
go get github.com/akimm-godaddy/dnstwister/dnstwistergo
```

## Usage

```go
package main

import (
    "fmt"
    "log"

    "github.com/akimm-godaddy/dnstwister/dnstwistergo"
)

func main() {
    fuzzer, err := dnstwistergo.NewDomainFuzzer(
        "example.com",
        "../dnstwister/dnstwist/database/effective_tld_names.dat",
    )
    if err != nil {
        log.Fatal(err)
    }

    results := fuzzer.Fuzz()

    for _, result := range results {
        fmt.Printf("%s: %s\n", result.Fuzzer, result.DomainName)
    }
}
```

## Domain Operations

```go
domain, err := dnstwistergo.NewDomain("münchen.de")
if err != nil {
    log.Fatal(err)
}

fmt.Println(domain.ToUnicode())  // münchen.de
fmt.Println(domain.ToASCII())    // xn--mnchen-3ya.de
fmt.Println(domain.ToHex())      // hex encoded ASCII
```

## Testing

```bash
cd dnstwistergo
go test -v
```

## License

This is a Go translation of the Python dnstwist library. The original dnstwist is licensed under Apache License 2.0 by Marcin Ulikowski. This Go translation follows the same principles for defensive security purposes only.
