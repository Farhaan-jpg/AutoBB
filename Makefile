.PHONY: build clean test

# Default target
build:
	go build -o autobb.exe .

# Cross-compile for Windows
build-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o autobb.exe .

# Build with CGO (SQLite support)
build-cgo:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=1 go build -o autobb.exe .

# Run tests
test:
	go test ./...

# Clean build artifacts
clean:
	rm -f autobb.exe
	rm -rf output/
	rm -rf autobb_data/

# Run full pipeline
run:
	go run . run $(domain)

# Just recon phase
recon:
	go run . recon $(domain)

# Just scan phase
scan:
	go run . scan $(domain)

# Just vuln phase
vuln:
	go run . vuln $(domain)

# Generate report
report:
	go run . report $(domain)
