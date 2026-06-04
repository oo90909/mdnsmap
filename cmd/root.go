package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mdnsmap/mdnsmap/internal/output"
	"github.com/mdnsmap/mdnsmap/internal/scanner"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

var (
	cidr    string
	ports   string
	threads int
	timeout int
	jsonOut bool
	verbose bool
)

var rootCmd = &cobra.Command{
	Use:   "mdnsmap",
	Short: "mDNS network asset mapping tool",
	Long:  "Production-grade mDNS-based asset discovery and fingerprinting tool",
	RunE:  run,
}

func init() {
	rootCmd.Flags().StringVar(&cidr, "cidr", "", "Target CIDR (e.g. 192.168.1.0/24)")
	rootCmd.Flags().StringVar(&ports, "ports", "1-65535", "Port range (e.g. 1-1024)")
	rootCmd.Flags().IntVar(&threads, "threads", 200, "Number of concurrent workers")
	rootCmd.Flags().IntVar(&timeout, "timeout", 5, "Timeout per probe in seconds")
	rootCmd.Flags().BoolVar(&jsonOut, "json", false, "Output in JSON format")
	rootCmd.Flags().BoolVar(&verbose, "verbose", false, "Verbose logging")
	_ = rootCmd.MarkFlagRequired("cidr")
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func run(cmd *cobra.Command, args []string) error {
	var logger *zap.Logger
	var err error
	if verbose {
		logger, err = zap.NewDevelopment()
	} else {
		logger, err = zap.NewProduction()
	}
	if err != nil {
		return fmt.Errorf("failed to init logger: %w", err)
	}
	defer logger.Sync()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("Received shutdown signal, stopping...")
		cancel()
	}()

	cfg := scanner.Config{
		CIDR:    cidr,
		Ports:   ports,
		Threads: threads,
		Timeout: time.Duration(timeout) * time.Second,
		Logger:  logger,
	}

	s, err := scanner.New(cfg)
	if err != nil {
		return fmt.Errorf("failed to create scanner: %w", err)
	}

	hosts, err := s.Run(ctx)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	if jsonOut {
		return output.JSON(os.Stdout, hosts)
	}
	return output.Text(os.Stdout, hosts)
}
