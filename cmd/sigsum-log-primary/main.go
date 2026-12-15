// Package main provides a sigsum-log-primary binary
package main

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/pborman/getopt/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"sigsum.org/log-go/internal/config"
	"sigsum.org/log-go/internal/db"
	"sigsum.org/log-go/internal/metrics"
	"sigsum.org/log-go/internal/node/primary"
	rateLimit "sigsum.org/log-go/internal/rate-limit"
	"sigsum.org/log-go/internal/state"
	"sigsum.org/log-go/internal/version"

	"sigsum.org/sigsum-go/v2/pkg/api"
	"sigsum.org/sigsum-go/v2/pkg/client"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/key"
	"sigsum.org/sigsum-go/v2/pkg/log"
	"sigsum.org/sigsum-go/v2/pkg/policy"
	"sigsum.org/sigsum-go/v2/pkg/server"
	token "sigsum.org/sigsum-go/v2/pkg/submit-token"
)

const metricPrefix = "sigsum_log_go_"

func ParseFlags(c *config.Config) {
	help := false
	versionFlag := false
	getopt.SetParameters("")
	getopt.FlagLong(&c.Primary.PolicyFile, "policy-file", 0, "Policy, if provided, defines the witnesses to query.")
	getopt.FlagLong(&c.Primary.RateLimitFile, "rate-limit-file", 0, "Enable rate limiting, based on given config file.", "file")
	getopt.FlagLong(&c.Primary.AllowTestDomain, "allow-test-domain", 0, "Allow submit tokens from test.sigsum.org.")
	getopt.FlagLong(&c.Primary.SecondaryURL, "secondary-url", 0, "Secondary node endpoint for fetching latest replicated tree head.", "url")
	getopt.FlagLong(&c.Primary.SecondaryPubkeyFile, "secondary-pubkey-file", 0, "Public key for secondary node.", "file")
	getopt.FlagLong(&c.Primary.SthFile, "sth-file", 0, "File where latest published STH is being stored.", "file")
	getopt.FlagLong(&c.Primary.MaxRange, "max-range", 0, "Maximum number of leaves that can be retrieved in a single request.")
	getopt.FlagLong(&c.Primary.MTLSCertFile, "mtls-cert", 0, "mTLS certificate chain for outgoing HTTPS witness requests (PEM).", "file")
	getopt.FlagLong(&c.Primary.MTLSKeyFile, "mtls-key", 0, "mTLS private key for outgoing HTTPS witness requests (PEM).", "file")
	getopt.FlagLong(&help, "help", '?', "Display help.")
	getopt.FlagLong(&versionFlag, "version", 0, "Display server version.")
	getopt.Parse()
	if help {
		getopt.PrintUsage(os.Stdout)
		os.Exit(0)
	}
	if versionFlag {
		fmt.Printf("log-go version: %s\n", version.ModuleVersion())
		os.Exit(0)
	}
}

func main() {
	var conf *config.Config

	// Read default values from the Config struct
	confFile, err := config.OpenConfigFile()
	if err != nil {
		log.Info("didn't find configuration file, using defaults: %v", err)
		conf = config.NewConfig()
	} else {
		conf, err = config.LoadConfig(confFile)
		if err != nil {
			log.Fatal("failed to parse config file: %v", err)
		}
	}

	// Allow flags to override them
	conf.ServerFlags(getopt.CommandLine)
	ParseFlags(conf)

	if len(conf.LogFile) > 0 {
		if err := log.SetLogFile(conf.LogFile); err != nil {
			log.Fatal("open log file failed: %v", err)
		}
	}
	if err := log.SetLevelFromString(conf.LogLevel); err != nil {
		log.Fatal("setup logging: %v", err)
	}
	moduleVersion := version.ModuleVersion()
	log.Info("log-go version: %s", moduleVersion)

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(collectors.NewGoCollector())
	sigsumReg := prometheus.WrapRegistererWithPrefix(metricPrefix, reg)

	policy, err := configuredPolicy(conf.PolicyFile)
	if err != nil {
		log.Fatal("Failed witness configuration: %v", err)
	}

	log.Debug("configuring log-go-primary")
	node, publicKey, httpClient, err := setupPrimaryFromFlags(conf)
	if err != nil {
		log.Fatal("setup primary: %v", err)
	}

	// wait for clean-up before exit
	var wg sync.WaitGroup
	defer wg.Wait()

	// Makes signal cancel state manager, and trigger server shutdown below.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	log.Debug("starting primary state manager routine")
	wg.Add(1)
	go func() {
		defer wg.Done()
		node.Stateman.Run(ctx, policy, conf.Interval, metrics.NewWitnessMetrics(sigsumReg), httpClient)
		log.Debug("state manager shutdown")
		cancel() // must have state manager running
	}()

	srvMetrics := metrics.NewServerMetrics(sigsumReg)

	externalMux := http.NewServeMux()
	// Register HTTP endpoints.
	log.Debug("adding external handler under prefix: %s", conf.Prefix)

	var pattern string
	if conf.Prefix == "" {
		pattern = "/"
	} else {
		pattern = "/" + conf.Prefix + "/"
	}
	externalMux.Handle(pattern, server.NewLog(&server.Config{
		Prefix:           conf.Prefix,
		Timeout:          conf.Timeout,
		HandlerDecorator: srvMetrics.Decorator,
	}, node))

	infoPage := []byte(fmt.Sprintf(`
<!DOCTYPE html>
<html><head><title>Sigsum log server</title></head><body>
<h1>This is a Sigsum log server</h1>
<ul>
  <li>Log key hash: %x</li>
  <li>URL prefix: %q</li>
  <li>Software version: %s</li>
</ul>
</body></html>
`[1:],
		crypto.HashBytes(publicKey[:]), html.EscapeString(conf.Prefix), html.EscapeString(moduleVersion)))

	externalMux.HandleFunc("GET "+pattern+"checkpoint", func(w http.ResponseWriter, r *http.Request) {
		cp := node.Stateman.CosignedCheckpoint()
		if err := cp.ToASCII(w); err != nil {
			log.Debug("%q: request failed: %v", r.URL.Path, err)
		}
	})
	externalMux.HandleFunc("GET "+pattern+"{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("content-type", "text/html")
		w.Write(infoPage)
	})
	if conf.Prefix != "" {
		externalMux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, conf.Prefix+"/", http.StatusMovedPermanently)
		})
	}
	extserver := &http.Server{Addr: conf.ExternalEndpoint, Handler: externalMux}

	internalMux := http.NewServeMux()
	log.Debug("adding internal handler under prefix: %s", conf.Prefix)
	internalMux.Handle("/", server.NewGetLeavesServer(&server.Config{
		Prefix:  conf.Prefix,
		Timeout: conf.Timeout,
		// No metrics. If we used the same logging id, we'd
		// get a mix of get-leaves metrics for internal and
		// external endpoint.
	},
		node.GetLeavesInternal))

	log.Debug("adding prometheus handler to internal mux, on path: /metrics")
	internalMux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	intserver := &http.Server{Addr: conf.InternalEndpoint, Handler: internalMux}

	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info("serving log nodes on %v/%v", conf.InternalEndpoint, conf.Prefix)
		if err = intserver.ListenAndServe(); err != http.ErrServerClosed {
			log.Error("serve(intserver): %v", err)
		}
		log.Debug("internal endpoints server shut down")
		cancel()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info("serving clients on %v/%v", conf.ExternalEndpoint, conf.Prefix)
		if err = extserver.ListenAndServe(); err != http.ErrServerClosed {
			log.Error("serve(server): %v", err)
		}
		log.Debug("public endpoints server shut down")
		cancel()
	}()

	<-ctx.Done()
	log.Debug("received shutdown signal")

	shutdownCtx, _ := context.WithTimeout(context.Background(), time.Second*60)
	log.Info("stopping http server, please wait...")
	extserver.Shutdown(shutdownCtx)
	log.Info("... done")
	log.Info("stopping internal api server, please wait...")
	intserver.Shutdown(shutdownCtx)
	log.Info("... done")
}

// setupPrimaryFromFlags() sets up a new sigsum primary node from flags.
func setupPrimaryFromFlags(conf *config.Config) (*primary.Primary, crypto.Ed25519PublicKey, *http.Client, error) {
	var p primary.Primary

	// Setup logging configuration.
	signer, err := key.ReadPrivateKeyFile(conf.KeyFile)
	if err != nil {
		return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("failed reading private key: %v", err)
	}
	publicKey := signer.Public()
	publicEd25519, ok := publicKey.(*crypto.Ed25519PublicKey)
	if !ok {
		return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("unexpected key type: %T", publicKey)
	}
	p.MaxRange = conf.MaxRange

	switch conf.Backend {
	default:
		return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("unknown backend %q, must be \"trillian\" (default) or \"ephemeral\"", conf.Backend)
	case "ephemeral":
		p.DbClient = db.NewMemoryDb()
	case "trillian":
		trillianClient, err := db.DialTrillian(conf.TrillianRpcServer, conf.Timeout, db.PrimaryTree, conf.TrillianTreeIDFile)
		if err != nil {
			return nil, crypto.Ed25519PublicKey{}, nil, err
		}
		p.DbClient = trillianClient
	}
	// Setup secondary node configuration.
	var secondary api.Secondary
	var secondaryPub *crypto.Ed25519PublicKey
	if conf.Primary.SecondaryURL != "" && conf.Primary.SecondaryPubkeyFile != "" {
		var err error
		secondaryPub, err = key.ReadEd25519PublicKeyFile(conf.Primary.SecondaryPubkeyFile)
		if err != nil {
			return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("failed to read secondary node pubkey: %v", err)
		}
		secondary = client.New(client.Config{URL: conf.Primary.SecondaryURL})
	}

	// Setup state manager.
	p.Stateman, err = state.NewStateManagerSingle(p.DbClient, signer, conf.Timeout,
		secondary, secondaryPub, conf.Primary.SthFile)
	if err != nil {
		return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("NewStateManagerSingle: %v", err)
	}

	p.TokenVerifier = token.NewDnsVerifier(publicEd25519)
	if len(conf.Primary.RateLimitFile) > 0 {
		f, err := os.Open(conf.Primary.RateLimitFile)
		if err != nil {
			return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("opening rate limit config file failed: %v", err)
		}
		p.RateLimiter, err = rateLimit.NewLimiter(f, conf.Primary.AllowTestDomain)
		if err != nil {
			return nil, crypto.Ed25519PublicKey{}, nil, fmt.Errorf("initializing rate limiter failed: %v", err)
		}
	} else {
		p.RateLimiter = rateLimit.NoLimit{}
	}

	httpClient, err := conf.Primary.HTTPClient()
	return &p, *publicEd25519, httpClient, err
}

func configuredPolicy(file string) (*policy.Policy, error) {
	if len(file) == 0 {
		return nil, nil
	}
	return policy.ReadPolicyFile(file)
}
