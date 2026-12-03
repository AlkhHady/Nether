# Nether 2.0

Nether is a Go-based web reconnaissance CLI that combines DNS, directory, file, and virtual host enumeration. Rather than trusting HTTP status codes alone, it compares responses against a baseline and inspects headers, titles, and body hashes to classify findings.

## Features

- Subdomain enumeration with A/AAAA resolution, CNAME and apex record lookups, wildcard filtering, and duplicate-IP grouping
- Wordlist-based directory discovery with bounded recursion
- File discovery across configured extensions using `Content-Type` and `Content-Disposition` checks
- Virtual host discovery using `Host` headers and TLS SNI against a pinned target IP
- Evidence-backed classification (`SUBDOMAIN`, `VHOST`, `DIRECTORY`, `FILE`, `UNKNOWN`) with confidence levels
- HTTP metadata capture for redirects, page titles, headers, and response sizes
- Optional JSON report export

## Requirements

- Go 1.22+
- A wordlist (`wordlist.txt` is included as a starter list)

DNS base domains must be ASCII or converted to punycode.

## Installation

Clone the repository and build:

```bash
git clone https://github.com/AlkhHady/Nether.git
cd Nether

go build -o nether .
./nether
```

Alternatively, run directly:

```bash
go run .
```

## Usage

Nether starts an interactive configuration prompt when executed without flags. Findings are printed as they are discovered. Prompt and finding markers use terminal colors when stdout is interactive; set `NO_COLOR` to disable colors. Choose `balanced` for conservative scanning or `fast` for high concurrency and unlimited request rate, then adjust workers, rate, and timeout for the target.

You will be asked to configure:

| Option          | Description                               |
| --------------- | ----------------------------------------- |
| Target URL      | Target address (`http://` or `https://`)  |
| Base domain     | Domain used for DNS enumeration           |
| Modules         | Subdomains, directories, files, or VHosts |
| Wordlist        | Wordlist path                             |
| Workers         | Maximum concurrent workers (1-500)        |
| Request rate    | HTTP requests per second and DNS candidate lookups per second; 0 means unlimited |
| Timeout         | Per-request timeout                       |
| Recursion depth | Maximum directory recursion               |
| HTTP method     | GET, HEAD, or OPTIONS                     |
| File extensions | Extensions to search for                  |
| VHost IP        | Optional destination IP                   |
| JSON output     | Report output path (`none` to disable)    |

Press Enter to accept the displayed defaults.

## Resource Classification

Nether compares discovered responses against a randomly generated negative-path baseline to reduce false positives. Classification considers response status, URL structure, redirects, headers, page titles, and body characteristics. Each finding includes evidence and a confidence level.

Classification is heuristic. A `200 OK` response does not necessarily mean a resource exists, and a `403 Forbidden` response does not confirm that a file or directory is present. VHost detection also compares candidate responses against the default host and a random catch-all hostname.

## Limitations

- Response fingerprints use at most the first 64 KiB of each response body; bodies are not saved.
- Redirects are followed only within the same scheme, hostname, and port.
- TLS certificate validation is not disabled.
- Default HTTP request rate is 10 requests/second across HTTP modules.
- DNS candidate lookups are paced separately at the configured request rate.
- HTTP/HTTPS probing of resolved subdomains is opt-in and disabled by default.
- Maximum worker count is 500.
- Maximum recursion depth is 5.
- Wildcard DNS matches are retained with low confidence.
- Subdomain HTTP probing checks both HTTP and HTTPS on default ports. Custom ports use the original scheme and port.
- Classification can produce false positives and false negatives.

Use conservative request rates and only test systems you own or have explicit authorization to assess.

## Development

Run the following checks before submitting changes:

```bash
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go build ./...
```

Tests use local HTTP test servers and do not scan public targets.

