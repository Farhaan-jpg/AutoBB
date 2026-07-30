# Building AutoBB

## Prerequisites

1. **Go 1.21+** - Download from https://go.dev/dl/
2. **Git** (optional) - For version control

## Build for Windows (64-bit)

```powershell
# Set environment variables
set GOOS=windows
set GOARCH=amd64

# With CGO (for SQLite support - requires mingw-w64)
set CGO_ENABLED=1
go build -o autobb.exe .

# Without CGO (pure Go, no SQLite - uses JSON storage)
set CGO_ENABLED=0
go build -o autobb.exe .
```

## Build with Make (if using Make for Windows)

```bash
make build    # Build for Windows
make clean    # Clean build artifacts
```

## Quick Build (if Go is in PATH)

```bash
cd autobb
go build -o autobb.exe .
```

## Test

```bash
go test ./...
```

## Usage

```bash
# Run full pipeline
autobb run example.com

# Run individual phases
autobb recon example.com
autobb scan example.com
autobb vuln example.com

# Generate reports from existing data
autobb report example.com

# With custom config
autobb run -c myconfig.yaml -t example.com

# With custom output directory
autobb run example.com -o ./my-reports
```

## Optional Dependencies

The tool has built-in capabilities that work without external tools.
For enhanced scanning, install these optional tools:

- **Nuclei** - https://github.com/projectdiscovery/nuclei
  - Template-based vulnerability scanning
  - Install: `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`

- **Subfinder** (optional enhancement) - https://github.com/projectdiscovery/subfinder

## Output

Reports are generated in the specified output directory (default: `./output/`):

```
output/
├── report.html       # Interactive HTML report with charts
├── report.md         # Markdown report
├── findings.json     # Machine-readable JSON export
└── evidence/
    ├── screenshots/  # Page screenshots
    ├── requests/     # Captured HTTP requests
    └── responses/    # Captured HTTP responses
```
