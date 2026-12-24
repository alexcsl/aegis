package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aegis-ai/aegis/internal/mcp"
	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/proxy"
	"github.com/aegis-ai/aegis/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "proxy":
		runProxy(os.Args[2:])
	case "check":
		exit(runCheck(os.Args[2:], os.Stdout))
	case "decisions":
		exit(listDecisions(operatorFromEnv(), os.Stdout))
	case "approve", "reject":
		if len(os.Args) != 3 {
			exit(fmt.Errorf("usage: aegis %s <decision-id>", os.Args[1]))
		}
		exit(resolveDecision(operatorFromEnv(), os.Args[2], os.Args[1], os.Stdout))
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n%s", os.Args[1], usage)
		os.Exit(1)
	}
}

const usage = `usage: aegis <command> [flags]

  serve       run the intercept API
  proxy       run the MCP proxy
  check       validate a policy config and preview decisions
  decisions   list calls that wait for approval
  approve ID  approve a waiting call
  reject ID   reject a waiting call

decisions, approve, and reject read AEGIS_URL and AEGIS_ADMIN_KEY.
`

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "aegis:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr        := fs.String("addr",         envOr("AEGIS_ADDR", ":8080"), "listen address")
	dbURL       := fs.String("db",           os.Getenv("DATABASE_URL"),    "postgres connection string")
	apiKey      := fs.String("key",          os.Getenv("AEGIS_API_KEY"),   "api key (X-Aegis-Key)")
	cfgPath     := fs.String("config",       "aegis.config.yaml",          "path to policy config")
	adminKey    := fs.String("admin-key",    os.Getenv("AEGIS_ADMIN_KEY"), "separate administrator key for approvals, listings, and metrics (X-Aegis-Key)")
	behindProxy := fs.Bool("behind-proxy",   false,                         "set when a TLS-terminating reverse proxy is in front of aegis")
	sessionTTL  := fs.Duration("session-ttl", 24*time.Hour,                "how long to keep idle sessions")
	_ = fs.Parse(args)

	requireNonEmpty("DATABASE_URL / --db", *dbURL)
	requireNonEmpty("AEGIS_API_KEY / --key", *apiKey)
	warnWeakKey(*apiKey)
	if *adminKey == "" || *adminKey == *apiKey {
		slog.Warn("administrator operations disabled: set AEGIS_ADMIN_KEY / --admin-key to a nonempty value different from AEGIS_API_KEY")
	}

	// Refuse to bind on a non-loopback address without an explicit acknowledgement
	// that a TLS-terminating proxy is in front. Passing --behind-proxy opts in.
	requireSafeAddr(*addr, *behindProxy)

	cfg, db := bootstrap(*cfgPath, *dbURL)
	defer db.Close()

	srv := proxy.NewServer(*addr, *apiKey, *adminKey, cfg, db, *behindProxy)
	slog.Info("aegis serve", "addr", *addr)
	if !*behindProxy {
		slog.Warn("serving over plain http — put a TLS-terminating proxy in front for production")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// prune expired sessions on a background ticker
	go runPruner(ctx, db, *sessionTTL)

	go reloadOnHangup(ctx, *cfgPath, srv.SetConfig)

	if err := srv.Start(ctx); err != nil {
		log.Fatal(err)
	}
}

func runProxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	upstream := fs.String("upstream", "", "upstream mcp server url")
	port := fs.String("port", envOr("AEGIS_PROXY_PORT", "4000"), "listen port on 127.0.0.1, ignored when --addr is set")
	addr := fs.String("addr", "", "listen address, for example :4000 (needs --behind-proxy unless loopback)")
	dbURL := fs.String("db", os.Getenv("DATABASE_URL"), "postgres connection string")
	apiKey := fs.String("key", os.Getenv("AEGIS_API_KEY"), "api key (X-Aegis-Key)")
	cfgPath := fs.String("config", "aegis.config.yaml", "path to policy config")
	behindProxy := fs.Bool("behind-proxy", false, "set when a TLS-terminating reverse proxy is in front of aegis")
	timeout := fs.Duration("timeout", 5*time.Minute, "time limit for one upstream call")
	sessionTTL := fs.Duration("session-ttl", 24*time.Hour, "how long to keep idle sessions")
	_ = fs.Parse(args)

	requireNonEmpty("--upstream", *upstream)
	requireNonEmpty("DATABASE_URL / --db", *dbURL)
	requireNonEmpty("AEGIS_API_KEY / --key", *apiKey)
	warnWeakKey(*apiKey)
	if *addr == "" {
		*addr = "127.0.0.1:" + *port
	}
	requireSafeAddr(*addr, *behindProxy)

	cfg, db := bootstrap(*cfgPath, *dbURL)
	defer db.Close()

	p, err := mcp.NewProxy(mcp.Options{
		Upstream:    *upstream,
		APIKey:      *apiKey,
		BehindProxy: *behindProxy,
		Timeout:     *timeout,
	}, db, cfg)
	if err != nil {
		log.Fatalf("create mcp proxy: %v", err)
	}
	slog.Info("aegis proxy", "addr", *addr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go runPruner(ctx, db, *sessionTTL)
	go reloadOnHangup(ctx, *cfgPath, p.SetConfig)

	if err := p.ListenAndServe(ctx, *addr); err != nil {
		log.Fatal(err)
	}
}

// reloadOnHangup applies the config at path on SIGHUP. An invalid config is logged
// and the previous one stays active.
func reloadOnHangup(ctx context.Context, path string, apply func(*policy.Config)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			cfg, err := loadConfig(path)
			if err != nil {
				slog.Error("sighup: config rejected", "err", err)
				continue
			}
			apply(cfg)
			slog.Info("config reloaded", "path", path)
		}
	}
}

func loadConfig(path string) (*policy.Config, error) {
	cfg, err := policy.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return cfg, cfg.Validate()
}

// requireSafeAddr refuses a non-loopback address unless the operator confirms that
// a TLS-terminating proxy is in front.
func requireSafeAddr(addr string, behindProxy bool) {
	if !behindProxy && !isLoopback(addr) {
		log.Fatal("aegis is about to listen on a non-loopback address over plain HTTP.\n" +
			"Put a TLS-terminating reverse proxy (nginx, caddy, etc.) in front and\n" +
			"restart with --behind-proxy to acknowledge this.")
	}
}

func bootstrap(cfgPath, dbURL string) (*policy.Config, *store.Store) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	ctx := context.Background()
	db, err := store.New(ctx, dbURL)
	if err != nil {
		log.Fatalf("connect db: %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		log.Fatalf("migrate: %v", err)
	}
	return cfg, db
}

// runPruner deletes sessions older than ttl every hour.
func runPruner(ctx context.Context, db *store.Store, ttl time.Duration) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := db.PruneExpiredSessions(ctx, ttl)
			if err != nil {
				slog.Error("prune sessions", "err", err)
			} else if n > 0 {
				slog.Info("pruned sessions", "count", n)
			}
		}
	}
}

func requireNonEmpty(name, val string) {
	if val == "" {
		log.Fatalf("%s is required", name)
	}
}

// warnWeakKey logs a warning when the API key is obviously too short or
// matches a known insecure default value.
func warnWeakKey(key string) {
	weakDefaults := []string{"dev-key", "changeme", "your-secret-key-here", "test", "secret", "password", "aegis"}
	if len(key) < 32 {
		slog.Warn("AEGIS_API_KEY is shorter than 32 characters — use a strong random key in production (e.g. openssl rand -hex 32)")
	}
	lower := strings.ToLower(key)
	for _, w := range weakDefaults {
		if lower == w {
			slog.Warn("AEGIS_API_KEY matches a known insecure default — replace it before exposing this service")
			return
		}
	}
}

// isLoopback reports whether addr is bound to a loopback interface only.
// Addresses that bind all interfaces (0.0.0.0, ::) are not loopback.
func isLoopback(addr string) bool {
	loopbacks := []string{"127.", "localhost:", "[::1]:"}
	for _, prefix := range loopbacks {
		if strings.HasPrefix(addr, prefix) {
			return true
		}
	}
	return false
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
