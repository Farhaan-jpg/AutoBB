package ui

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Phase represents a pipeline phase.
type Phase int

const (
	PhaseRecon  Phase = 1
	PhaseScan   Phase = 2
	PhaseVuln   Phase = 3
	PhaseReport Phase = 4
)

func (p Phase) String() string {
	switch p {
	case PhaseRecon:
		return "Reconnaissance"
	case PhaseScan:
		return "Scanning"
	case PhaseVuln:
		return "Vulnerability Assessment"
	case PhaseReport:
		return "Reporting"
	default:
		return "Unknown"
	}
}

// ProgressTracker tracks and displays pipeline progress.
type ProgressTracker struct {
	mu             sync.Mutex
	startTime      time.Time
	phaseStartTime time.Time
	currentPhase   Phase
	totalTasks     int
	completedTasks int
	findingsFound  int
	phaseDurations []time.Duration
	verbose        bool
}

// NewProgressTracker creates a new progress tracker.
func NewProgressTracker(verbose bool) *ProgressTracker {
	return &ProgressTracker{
		startTime:      time.Now(),
		phaseDurations: make([]time.Duration, 4),
		verbose:        verbose,
	}
}

// StartPhase begins a new phase.
func (pt *ProgressTracker) StartPhase(phase Phase, totalTasks int) {
	pt.mu.Lock()

	if pt.currentPhase > 0 {
		pt.phaseDurations[pt.currentPhase-1] = time.Since(pt.phaseStartTime)
	}

	pt.currentPhase = phase
	pt.phaseStartTime = time.Now()
	pt.totalTasks = totalTasks
	pt.completedTasks = 0

	pt.printPhaseHeaderLocked()
	pt.mu.Unlock()
}

// CompleteTask marks one task as completed in the current phase.
func (pt *ProgressTracker) CompleteTask(taskName string) {
	pt.mu.Lock()
	pt.completedTasks++
	pt.mu.Unlock()
	pt.render()
}

// FindingFound increments the findings counter.
func (pt *ProgressTracker) FindingFound() {
	pt.mu.Lock()
	pt.findingsFound++
	pt.mu.Unlock()
}

// PrintFinding prints a finding as it's discovered (real-time).
func (pt *ProgressTracker) PrintFinding(severity, title, url string) {
	severityColor := severityColor(severity)
	icon := severityIcon(severity)
	fmt.Printf("\r%s%s %s%s  %s\n", clearLine, icon, severityColor, title, url)
	pt.render()
}

// PrintLog prints a log message without disrupting the progress bar.
func (pt *ProgressTracker) PrintLog(level, msg string) {
	prefix := map[string]string{
		"info":  "[*]",
		"warn":  "[!]",
		"error": "[-]",
		"debug": "[.]",
	}
	p := prefix[level]
	if p == "" {
		p = "[*]"
	}
	fmt.Printf("\r%s%s %s\n", clearLine, p, msg)
	pt.render()
}

// render prints the current progress bar line. Locks the mutex.
func (pt *ProgressTracker) render() {
	pt.mu.Lock()
	pt.renderLocked()
	pt.mu.Unlock()
}

// renderLocked prints the progress bar assuming the mutex is already held.
func (pt *ProgressTracker) renderLocked() {
	elapsed := time.Since(pt.startTime)
	phaseElapsed := time.Since(pt.phaseStartTime)

	// Build progress bar
	barWidth := 20
	progress := 0
	if pt.totalTasks > 0 {
		progress = (pt.completedTasks * barWidth) / pt.totalTasks
	}
	bar := strings.Repeat("=", progress) + strings.Repeat("-", barWidth-progress)
	percent := 0
	if pt.totalTasks > 0 {
		percent = (pt.completedTasks * 100) / pt.totalTasks
	}

	// Estimate remaining time for current phase
	var eta string
	if pt.completedTasks > 0 {
		avgPerTask := phaseElapsed / time.Duration(pt.completedTasks)
		remaining := avgPerTask * time.Duration(pt.totalTasks-pt.completedTasks)
		if remaining > time.Second {
			eta = fmt.Sprintf(" ~%s remaining", remaining.Round(time.Second))
		}
	}

	// Estimate total progress across all 4 phases
	totalProgress := ((int(pt.currentPhase)-1)*25 + percent/4)
	if totalProgress > 100 {
		totalProgress = 100
	}

	phaseBarWidth := 10
	phaseProgress := (percent * phaseBarWidth) / 100
	phaseBar := strings.Repeat("█", phaseProgress) + strings.Repeat("░", phaseBarWidth-phaseProgress)

	fmt.Printf("\r%s[%s] Phase %d/4: %-30s %s %3d%% | %s elapsed%s | %d findings  ",
		clearLine,
		phaseBar,
		pt.currentPhase,
		pt.currentPhase.String(),
		bar,
		percent,
		elapsed.Round(time.Second),
		eta,
		pt.findingsFound,
	)
}

func (pt *ProgressTracker) printPhaseHeaderLocked() {
	// Don't show phase 0 (before StartPhase)
	if pt.currentPhase == 0 {
		return
	}
	fmt.Printf("\n%s━━━ Phase %d/%d: %s ━━━%s\n", clearLine, pt.currentPhase, 4, pt.currentPhase.String(), clearLine)
	pt.renderLocked()
}

// Finish marks the pipeline as complete.
func (pt *ProgressTracker) Finish() {
	pt.mu.Lock()

	total := time.Since(pt.startTime)
	fmt.Printf("\n\n%s✅ Pipeline Complete! Duration: %s | Total Findings: %d\n",
		clearLine, total.Round(time.Second), pt.findingsFound)
	fmt.Printf("%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", clearLine)

	pt.mu.Unlock()
}

func severityColor(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "\033[31;1m" // bright red
	case "high":
		return "\033[33;1m" // bright yellow
	case "medium":
		return "\033[33m" // yellow
	case "low":
		return "\033[34m" // blue
	case "info":
		return "\033[36m" // cyan
	default:
		return "\033[0m"
	}
}

func severityIcon(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "🔴"
	case "high":
		return "🟠"
	case "medium":
		return "🟡"
	case "low":
		return "🔵"
	case "info":
		return "ℹ️"
	default:
		return "●"
	}
}

// ANSI clear line code
const clearLine = "\033[2K\r"

// Spinner displays a simple ASCII spinner for long operations.
type Spinner struct {
	chars   []string
	pos     int
	message string
}

// NewSpinner creates a new spinner.
func NewSpinner(msg string) *Spinner {
	return &Spinner{
		chars:   []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
		message: msg,
	}
}

// Tick advances the spinner.
func (s *Spinner) Tick() {
	if s.pos >= len(s.chars) {
		s.pos = 0
	}
	fmt.Printf("\r%s%s %s", clearLine, s.chars[s.pos], s.message)
	s.pos++
}

// Done stops the spinner.
func (s *Spinner) Done() {
	fmt.Printf("\r%s✓ %s\n", clearLine, s.message)
}
