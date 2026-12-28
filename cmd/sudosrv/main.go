// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/sudosrv/main.go
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/relay"
	"sudosrv/internal/server"
	"time"
)

const (
	// Application metadata
	appName = "sudosrv"

	// Exit codes following standard conventions
	exitSuccess = 0
	exitFailure = 1
	exitConfig  = 2
	exitServer  = 3

	// Timeouts
	shutdownTimeout = 30 * time.Second
)

// versionUnset is what appVersion reads in a build that did not inject one.
//
// Deliberately not a number. The version used to be a hardcoded "1.0.0" while
// the VERSION file said 0.1.0, so `-version` confidently reported something no
// package had ever shipped. A word cannot be mistaken for a release, which
// makes an uninjected binary obvious instead of quietly wrong.
const versionUnset = "dev"

// appVersion is set at build time from the top-level VERSION file:
//
//	go build -ldflags "-X main.appVersion=$(cat VERSION)"
//
// The Makefile and all three packaging recipes pass it. A var, not a const,
// because -X can only write to a variable.
var appVersion = versionUnset

// Error types for structured exit code classification.
// Using errors.As instead of string matching for reliable error categorization.

type configError struct{ err error }

func (e *configError) Error() string { return e.err.Error() }
func (e *configError) Unwrap() error { return e.err }

type serverError struct{ err error }

func (e *serverError) Error() string { return e.err.Error() }
func (e *serverError) Unwrap() error { return e.err }

// CommandLineFlags encapsulates all command-line arguments
type CommandLineFlags struct {
	ConfigFile *string
	Version    *bool
	Help       *bool
	LogLevel   *string
	DryRun     *bool
	Validate   *bool

	// signals is what main catches SIGHUP with. Nil, for a caller other than
	// main, has runApplication catch it itself.
	signals *server.Signals
}

func main() {
	// Before anything else, flags and configuration included: the default
	// action of SIGHUP kills the process, and logrotate and "systemctl reload"
	// send it without asking whether startup has finished. A reload asked for
	// now runs once the server is up.
	signals := catchReload()

	// Parse command-line flags with enhanced options
	flags := parseCommandLineFlags()
	flags.signals = signals

	// Handle version and help flags early
	if *flags.Version {
		fmt.Printf("%s version %s\n", appName, appVersion)
		os.Exit(exitSuccess)
	}

	if *flags.Help {
		flag.Usage()
		os.Exit(exitSuccess)
	}

	// Initialize application with proper error handling
	if err := runApplication(flags); err != nil {
		handleApplicationError(err)
	}
}

// catchReload returns signals that already catch SIGHUP.
func catchReload() *server.Signals {
	signals := server.NewSignals()
	signals.CatchReload()
	return signals
}

// parseCommandLineFlags sets up and parses all command-line flags
func parseCommandLineFlags() *CommandLineFlags {
	flags := &CommandLineFlags{
		ConfigFile: flag.String("config", "config.yaml", "Path to the configuration file"),
		Version:    flag.Bool("version", false, "Show version information and exit"),
		Help:       flag.Bool("help", false, "Show help information and exit"),
		LogLevel:   flag.String("log-level", "", "Override log level (debug, info, warn, error)"),
		DryRun:     flag.Bool("dry-run", false, "Validate configuration and exit without starting server"),
		Validate:   flag.Bool("validate", false, "Validate configuration file and exit"),
	}

	// Customize usage message
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS]\n\n", appName)
		fmt.Fprintf(os.Stderr, "%s - A sudo session logging server\n\n", appName)
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -config /etc/sudosrv/config.yaml\n", appName)
		fmt.Fprintf(os.Stderr, "  %s -validate -config config.yaml\n", appName)
		fmt.Fprintf(os.Stderr, "  %s -dry-run -log-level debug\n", appName)
	}

	flag.Parse()
	return flags
}

// runApplication contains the main application logic with proper error handling
func runApplication(flags *CommandLineFlags) error {
	// The report-only modes leave SIGHUP its default action.
	signals := flags.signals
	switch reportOnly := *flags.Validate || *flags.DryRun; {
	case signals == nil && reportOnly:
		signals = server.NewSignals()
	case signals == nil:
		signals = catchReload()
	case reportOnly:
		signals.Release()
	}

	// Load and validate configuration
	cfg, err := loadAndValidateConfig(*flags.ConfigFile)
	if err != nil {
		return &configError{err: fmt.Errorf("configuration error: %w", err)}
	}

	// Both report-only modes also load what startup would load.
	if *flags.Validate || *flags.DryRun {
		if err := checkStartupInputs(cfg); err != nil {
			return &configError{err: fmt.Errorf("configuration error: %w", err)}
		}
	}

	// Handle validation-only mode
	if *flags.Validate {
		fmt.Println(validationSummary(*flags.ConfigFile, os.Geteuid()))
		return nil
	}

	// Setup structured logging with enhanced configuration
	logLevel, err := setupStructuredLogging(cfg, *flags.LogLevel)
	if err != nil {
		return &configError{err: fmt.Errorf("logging setup error: %w", err)}
	}

	slog.Info("Application starting",
		"app", appName,
		"version", appVersion,
		"config_file", *flags.ConfigFile,
		"mode", cfg.Server.Mode,
		"log_level", logLevel.Level().String())

	// Handle dry-run mode
	if *flags.DryRun {
		slog.Info("Dry-run mode: configuration validated successfully")
		return nil
	}

	// Initialize relay cache cleanup if in relay mode
	if err := initializeRelayMode(cfg); err != nil {
		return &configError{err: fmt.Errorf("relay initialization error: %w", err)}
	}

	// Create and start the server with proper lifecycle management
	return runServerWithGracefulShutdown(cfg, flags, logLevel, signals)
}

// loadAndValidateConfig loads configuration with enhanced error handling
func loadAndValidateConfig(configPath string) (*config.Config, error) {
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return nil, err
	}

	// Perform additional validation
	if err := validateConfiguration(cfg); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}

	return cfg, nil
}

// validateConfiguration delegates to config.Validate so the same rules apply
// to SIGHUP reload (see server.reload).
//
// The event-log settings are checked separately because their tables live in
// internal/eventlog, which imports internal/config -- folding the check into
// config.Validate would make that cycle. Running it here means -validate and
// -dry-run catch an unknown facility or priority without the daemon starting.
func validateConfiguration(cfg *config.Config) error {
	if err := config.Validate(cfg); err != nil {
		return err
	}
	if err := server.CheckTLS12CipherNames(cfg); err != nil {
		return err
	}
	return eventlog.Validate(eventlog.SettingsFrom(cfg))
}

// setupStructuredLogging configures logging with enhanced options.
// Returns a *slog.LevelVar that can be dynamically updated (e.g., on SIGHUP).
func setupStructuredLogging(cfg *config.Config, logLevelOverride string) (*slog.LevelVar, error) {
	// Determine log level with override support
	logLevelStr := cfg.Server.ServerOperationalLogLevel
	if logLevelOverride != "" {
		logLevelStr = logLevelOverride
	}

	parsedLevel, err := config.ParseLogLevel(logLevelStr)
	if err != nil {
		return nil, fmt.Errorf("invalid log level: %w", err)
	}

	// Use LevelVar for dynamic log level changes at runtime
	logLevel := new(slog.LevelVar)
	logLevel.Set(parsedLevel)

	// Create and set the logger
	addSource := parsedLevel <= slog.LevelDebug // Add source info for debug level
	logger := slog.New(newLogHandler(os.Stdout, logLevel, addSource))
	slog.SetDefault(logger)

	slog.Info("Structured logging initialized",
		"level", parsedLevel.String(),
		"source_enabled", addSource)

	return logLevel, nil
}

// initializeRelayMode handles relay-specific filesystem setup.
// Orphaned file recovery is started by the Server during Start(), so it runs
// under the server's waitGroup and context (see server.Server.Start).
func initializeRelayMode(cfg *config.Config) error {
	if cfg.Server.Mode != "relay" {
		return nil
	}

	slog.Info("Initializing relay mode", "cache_directory", cfg.Relay.RelayCacheDirectory)

	relay.LogSettingWarnings(&cfg.Relay)

	// 0700 matches relay.NewSession: cache files carry raw sudo I/O (keystrokes,
	// sometimes passwords — the storage password filter does not apply to the
	// relay cache writer), so group/other must not even traverse the directory.
	// MkdirAll does not chmod a pre-existing directory, so enforce the mode
	// explicitly to repair directories created by older releases (0750).
	if err := os.MkdirAll(cfg.Relay.RelayCacheDirectory, 0700); err != nil {
		return fmt.Errorf("failed to create relay cache directory: %w", err)
	}
	if err := os.Chmod(cfg.Relay.RelayCacheDirectory, 0700); err != nil {
		return fmt.Errorf("failed to tighten relay cache directory permissions: %w", err)
	}

	return nil
}

// runServerWithGracefulShutdown manages server lifecycle with proper shutdown handling
func runServerWithGracefulShutdown(cfg *config.Config, flags *CommandLineFlags, logLevel *slog.LevelVar, signals *server.Signals) error {
	// Create server instance
	srv, err := server.NewServer(cfg, *flags.ConfigFile, logLevel)
	if err != nil {
		return &serverError{err: fmt.Errorf("failed to create server: %w", err)}
	}
	if *flags.LogLevel != "" {
		srv.PinLogLevel()
	}

	// From the first listener on, a termination signal has to shut down
	// cleanly. One that arrives during Start is acted on by Wait.
	signals.CatchStop()

	// Start server
	if err := srv.Start(); err != nil {
		return &serverError{err: fmt.Errorf("failed to start server: %w", err)}
	}

	slog.Info("Server started successfully")

	// Wait for shutdown signal and handle graceful shutdown.
	// shutdownTimeout bounds how long we wait for goroutines after SIGTERM/SIGINT
	// before logging and returning so the process can actually exit.
	srv.Wait(signals, shutdownTimeout)

	slog.Info("Server shutdown completed")
	return nil
}

// handleApplicationError provides centralized error handling with appropriate exit codes.
func handleApplicationError(err error) {
	var exitCode int
	if _, ok := errors.AsType[*configError](err); ok {
		exitCode = exitConfig
		slog.Error("Configuration error", "error", err)
	} else if _, ok := errors.AsType[*serverError](err); ok {
		exitCode = exitServer
		slog.Error("Server error", "error", err)
	} else {
		exitCode = exitFailure
		slog.Error("Application error", "error", err)
	}

	os.Exit(exitCode)
}
