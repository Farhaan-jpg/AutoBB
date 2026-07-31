package db

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/config"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/google/uuid"
)

// Storage defines the persistence interface.
type Storage interface {
	Init() error
	Close() error
	SaveFindings(targetDomain string, findings []model.Finding) error
	LoadFindings(targetDomain string) ([]model.Finding, error)
	LoadAllFindings() ([]model.Finding, error)
	SaveTargetState(state *model.TargetState) error
	LoadTargetState(targetDomain string) (*model.TargetState, error)
	SaveScanResult(result *model.ScanResult) error
	LoadScanResults() ([]*model.ScanResult, error)
}

// JSONStore implements Storage using JSON files.
type JSONStore struct {
	basePath string
	mu       sync.RWMutex
}

// NewStorage creates a new storage backend based on config.
func NewStorage(cfg config.DBConfig) (Storage, error) {
	switch cfg.Type {
	case "json":
		path := cfg.Path
		if path == "" {
			path = "./autobb_data"
		}
		return NewJSONStore(path), nil
	case "sqlite":
		return nil, fmt.Errorf("sqlite storage not yet supported")
	default:
		return nil, fmt.Errorf("unknown storage type: %s", cfg.Type)
	}
}

// NewJSONStore creates a new JSON file store.
func NewJSONStore(basePath string) *JSONStore {
	return &JSONStore{basePath: basePath}
}

func (s *JSONStore) Init() error {
	dirs := []string{
		s.basePath,
		filepath.Join(s.basePath, "findings"),
		filepath.Join(s.basePath, "targets"),
		filepath.Join(s.basePath, "results"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return fmt.Errorf("creating db dir %s: %w", d, err)
		}
	}
	return nil
}

func (s *JSONStore) Close() error { return nil }

func (s *JSONStore) SaveFindings(targetDomain string, findings []model.Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := filepath.Join(s.basePath, "findings", sanitizeFileName(targetDomain)+".json")
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling findings: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

func (s *JSONStore) LoadFindings(targetDomain string) ([]model.Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	path := filepath.Join(s.basePath, "findings", sanitizeFileName(targetDomain)+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading findings: %w", err)
	}
	var findings []model.Finding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, fmt.Errorf("unmarshaling findings: %w", err)
	}
	return findings, nil
}

func (s *JSONStore) LoadAllFindings() ([]model.Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	dir := filepath.Join(s.basePath, "findings")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading findings dir: %w", err)
	}

	var all []model.Finding
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var findings []model.Finding
		if err := json.Unmarshal(data, &findings); err != nil {
			continue
		}
		all = append(all, findings...)
	}
	return all, nil
}

func (s *JSONStore) SaveTargetState(state *model.TargetState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := filepath.Join(s.basePath, "targets", sanitizeFileName(state.Target.Domain)+".json")
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling target state: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

func (s *JSONStore) LoadTargetState(targetDomain string) (*model.TargetState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	path := filepath.Join(s.basePath, "targets", sanitizeFileName(targetDomain)+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading target state: %w", err)
	}
	var state model.TargetState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("unmarshaling target state: %w", err)
	}
	return &state, nil
}

func (s *JSONStore) SaveScanResult(result *model.ScanResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if result.StartTime.IsZero() {
		result.StartTime = time.Now()
	}
	if result.EndTime.IsZero() {
		result.EndTime = time.Now()
	}

	filename := fmt.Sprintf("%s_%s.json",
		sanitizeFileName(result.TargetDomain),
		result.StartTime.Format("20060102_150405"),
	)
	path := filepath.Join(s.basePath, "results", filename)
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling scan result: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

func (s *JSONStore) LoadScanResults() ([]*model.ScanResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	dir := filepath.Join(s.basePath, "results")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading results dir: %w", err)
	}

	var results []*model.ScanResult
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var result model.ScanResult
		if err := json.Unmarshal(data, &result); err != nil {
			continue
		}
		results = append(results, &result)
	}

	// Sort by start time descending
	sort.Slice(results, func(i, j int) bool {
		return results[i].StartTime.After(results[j].StartTime)
	})

	return results, nil
}

// DeduplicateFindings removes duplicate findings based on DedupHash.
func DeduplicateFindings(findings []model.Finding) []model.Finding {
	seen := make(map[string]bool)
	var unique []model.Finding

	for _, f := range findings {
		if f.DedupHash == "" {
			f.ComputeDedupHash()
		}
		if seen[f.DedupHash] {
			continue
		}
		seen[f.DedupHash] = true
		unique = append(unique, f)
	}

	return unique
}

// GenerateID generates a unique finding ID.
func GenerateID() string {
	return uuid.New().String()[:8]
}

func sanitizeFileName(name string) string {
	result := make([]byte, 0, len(name))
	for _, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			result = append(result, c)
		} else if c == '.' {
			result = append(result, '_')
		}
	}
	return string(result)
}

