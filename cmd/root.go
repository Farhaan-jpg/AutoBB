package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/Farhaan-jpg/autobb/pkg/config"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	cfgFile      string
	targetDomain string
	outputDir    string
	quiet        bool
	verbose      bool
	concurrency  int
	timeout      int
	rateLimit    float64

	globalConfig *config.Config
	globalLogger Logger
)

// Logger provides simple logging.
type Logger struct {
	Verbose bool
	Quiet   bool
}

func (l Logger) Info(format string, args ...interface{}) {
	if !l.Quiet {
		fmt.Fprintf(os.Stdout, color.GreenString("[+] ")+format+"\n", args...)
	}
}

func (l Logger) Warn(format string, args ...interface{}) {
	if !l.Quiet {
		fmt.Fprintf(os.Stdout, color.YellowString("[!] ")+format+"\n", args...)
	}
}

func (l Logger) Error(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, color.RedString("[-] ")+format+"\n", args...)
}

func (l Logger) Debug(format string, args ...interface{}) {
	if l.Verbose && !l.Quiet {
		fmt.Fprintf(os.Stdout, color.CyanString("[*] ")+format+"\n", args...)
	}
}

func (l Logger) Print(format string, args ...interface{}) {
	if !l.Quiet {
		fmt.Fprintf(os.Stdout, format+"\n", args...)
	}
}

// rootCmd represents the base command.
var rootCmd = &cobra.Command{
	Use:   "autobb",
	Short: "AutoBB - Automated Bug Bounty Tool",
	Long: `AutoBB is an automated reconnaissance, scanning, and vulnerability
assessment tool for authorized bug bounty testing.

It covers the full pipeline: reconnaissance → scanning → vulnerability
assessment → reporting. Use 'autobb run <domain>' for the full pipeline.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Load config
		cfg, err := config.Load(cfgFile)
		if err != nil {
			// If config file doesn't exist, use defaults.
			// Note: errors.Is is used because os.IsNotExist does not unwrap
			// %w-wrapped errors on Windows.
			if errors.Is(err, fs.ErrNotExist) {
				cfg = config.DefaultConfig()
			} else {
				return fmt.Errorf("error loading config: %w", err)
			}
		}
		globalConfig = cfg
		httpx.SetHeaders(cfg.CustomHeaders)

		// Apply overrides from CLI flags
		if targetDomain != "" {
			cfg.Target.Domains = strings.Split(targetDomain, ",")
		}
		if outputDir != "" {
			cfg.Report.OutputDir = outputDir
		}
		if concurrency > 0 {
			cfg.RateLimit.Concurrency = concurrency
		}
		if timeout > 0 {
			cfg.RateLimit.Timeout = timeout
		}
		if rateLimit > 0 {
			cfg.RateLimit.RequestsPerSecond = rateLimit
		}

		globalLogger = Logger{
			Verbose: verbose,
			Quiet:   quiet,
		}

		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize()

	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "config.yaml", "Path to config file")
	rootCmd.PersistentFlags().StringVarP(&targetDomain, "target", "t", "", "Target domain(s), comma-separated")
	rootCmd.PersistentFlags().StringVarP(&outputDir, "output", "o", "", "Output directory")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "Suppress output")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().IntVarP(&concurrency, "concurrency", "", 0, "Concurrency level")
	rootCmd.PersistentFlags().IntVarP(&timeout, "timeout", "", 0, "HTTP timeout in seconds")
	rootCmd.PersistentFlags().Float64VarP(&rateLimit, "rate-limit", "", 0, "Requests per second")
}

// GetConfig returns the loaded global config.
func GetConfig() *config.Config {
	return globalConfig
}

// GetLogger returns the global logger.
func GetLogger() Logger {
	return globalLogger
}

