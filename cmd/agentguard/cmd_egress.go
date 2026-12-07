package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/muratataturo/pocagentguard/internal/config"
	"github.com/muratataturo/pocagentguard/internal/proxy"
)

func runEgressProxyCmd(cfg config.Config, args []string) error {
	fs := flag.NewFlagSet("egress-proxy", flag.ExitOnError)
	listenAddr := fs.String("listen", "127.0.0.1:18888", "address to listen on (host:port)")
	modeOverride := fs.String("mode", "", "optional mode override (enforce|audit-only|off)")
	_ = fs.Parse(args)

	if *modeOverride != "" {
		switch *modeOverride {
		case config.ModeEnforce, config.ModeAuditOnly, config.ModeOff:
			cfg.Mode = *modeOverride
		default:
			return fmt.Errorf("invalid mode: %s", *modeOverride)
		}
	}

	ep := proxy.NewEgressProxy(cfg)
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           ep,
		ReadHeaderTimeout: 15 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[agentguard] egress-proxy listening on http://%s (mode=%s)\n", *listenAddr, cfg.Mode)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case err := <-errCh:
		return err
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}
