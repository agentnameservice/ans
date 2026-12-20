// Command ans-ra runs the ANS Registration Authority HTTP server.
//
// Binaries:
//
//	ans-ra --config config/ra-local.yaml
//
// The RA exposes the V2 /v2/ans/* routes and pushes signed registration
// events to the Transparency Log (ans-tl) via a durable outbox.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/agentnameservice/ans/internal/adapter/auth"
	"github.com/agentnameservice/ans/internal/adapter/cert"
	"github.com/agentnameservice/ans/internal/adapter/challenge"
	"github.com/agentnameservice/ans/internal/adapter/didresolver"
	"github.com/agentnameservice/ans/internal/adapter/dns"
	"github.com/agentnameservice/ans/internal/adapter/docsui"
	"github.com/agentnameservice/ans/internal/adapter/ensverifier"
	"github.com/agentnameservice/ans/internal/adapter/eventbus"
	"github.com/agentnameservice/ans/internal/adapter/keymanager"
	"github.com/agentnameservice/ans/internal/adapter/leiverifier"
	"github.com/agentnameservice/ans/internal/adapter/store/sqlite"
	"github.com/agentnameservice/ans/internal/adapter/tlclient"
	"github.com/agentnameservice/ans/internal/config"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/handler"
	ramiddleware "github.com/agentnameservice/ans/internal/ra/middleware"
	raoutbox "github.com/agentnameservice/ans/internal/ra/outbox"
	"github.com/agentnameservice/ans/internal/ra/service"
)

// Build info injected at build time via -ldflags.
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

// verifierTypeNoop is the config value selecting a kind's zero-infra
// quickstart verifier (waives an external binding — NOT for production).
const verifierTypeNoop = "noop"

// ensStartupCheckTimeout bounds the startup eth_chainId probe of the ens
// rpc endpoint.
const ensStartupCheckTimeout = 10 * time.Second

func main() {
	cfgPath := flag.String("config", "config/ra-local.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("ans-ra %s (%s) built %s\n", version, commit, date)
		return
	}

	if err := run(*cfgPath); err != nil {
		log.Error().Err(err).Msg("server exited with error")
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	cfg, err := config.LoadRA(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger := buildLogger(cfg.Log)
	logger.Info().
		Str("version", version).Str("commit", commit).
		Str("config", cfgPath).
		Msg("starting ans-ra")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Storage.
	db, err := sqlite.Open(ctx, cfg.Store.SQLite.Path)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Warn().Err(err).Msg("db close")
		}
	}()

	agents := sqlite.NewAgentStore(db)
	endpoints := sqlite.NewEndpointStore(db)
	certsStore := sqlite.NewCertificateStore(db)
	byoc := sqlite.NewByocCertificateStore(db)
	renewals := sqlite.NewRenewalStore(db)
	outbox := sqlite.NewOutboxStore(db)
	feedStore := sqlite.NewFeedStore(db, cfg.EventsFeed.Retention)
	identityStore := sqlite.NewIdentityStore(db)
	identityLinks := sqlite.NewIdentityLinkStore(db)

	// Crypto.
	km, err := buildKeyManager(ctx, cfg.Keys, logger)
	if err != nil {
		return fmt.Errorf("open key manager: %w", err)
	}
	signerKeyID := cfg.Signer.KeyID
	if signerKeyID == "" {
		signerKeyID = "ans-ra-signer"
	}
	if _, err := km.EnsureKey(ctx, signerKeyID, port.AlgorithmECDSAP256); err != nil {
		return fmt.Errorf("ensure signer key: %w", err)
	}
	signerPub, err := km.GetPublicKey(ctx, signerKeyID)
	if err != nil {
		return fmt.Errorf("signer pubkey: %w", err)
	}
	logger.Info().
		Str("keyId", signerKeyID).
		Str("raId", cfg.Signer.RaID).
		Str("fingerprint", keymanager.KeyFingerprint(signerPub)).
		Msg("RA signer ready — register the public key in the TL producer-key store")

	// CA & validators.
	identityCA, err := buildIdentityCA(ctx, cfg.CA.Self, logger)
	if err != nil {
		return fmt.Errorf("init identity ca: %w", err)
	}
	// Optional server certificate issuer — enables the serverCsrPEM
	// path at registration and renewal. When the config block is
	// absent the RA accepts only BYOC (serverCertificatePEM).
	// `ca.server.type` selects the adapter: "self" (default) is the
	// in-process self-signed CA; "acme" is an external RFC 8555
	// provider such as Let's Encrypt. Both implement the same
	// port.ServerCertificateIssuer order lifecycle.
	var serverCA port.ServerCertificateIssuer
	if cfg.CA.Server != nil {
		serverCA, err = buildServerIssuer(cfg.CA.Server, logger)
		if err != nil {
			return err
		}
	} else {
		logger.Info().Msg("no server issuer configured — serverCsrPEM path disabled (BYOC-only)")
	}
	validator, err := buildCertificateValidator(ctx, cfg.CA, serverCA)
	if err != nil {
		return fmt.Errorf("init certificate validator: %w", err)
	}

	// DNS verifier.
	var dnsVerifier = selectDNSVerifier(cfg)

	// did:web resolver — noop (quickstart) or hardened web fetch,
	// the identity surface's analog of the DNS verifier selection.
	didResolver := selectDIDResolver(cfg, logger)
	// vLEI control verifier — noop (quickstart) or HTTP client for an internal vlei-verifier,
	// the lei kind's analog of
	// the did:web resolver selection.
	leiVerifier := selectLEIVerifier(cfg, logger)
	// ens control verifier — off (kind unregistered), noop (quickstart:
	// real signature, waived owner binding), or rpc (real: on-chain owner
	// via UniversalHelper.findExactOwner + signature), the ens kind's
	// analog of the vLEI verifier selection.
	ensVerifier, err := selectENSVerifier(cfg, logger)
	if err != nil {
		return fmt.Errorf("init ens verifier: %w", err)
	}
	logger.Info().
		Str("resolver", cfg.Identity.Resolver.Type).
		Str("vleiVerifier", cfg.VLEI.Type).
		Str("ensVerifier", cfg.ENS.Type).
		Dur("challengeTTL", cfg.Identity.ChallengeTTL).
		Msg("verified-identity surface configured")

	if cfg.VLEI.Type == verifierTypeNoop {
		logger.Warn().Msg("vlei.type=noop — signature & authorization checks waived, NOT for production")
	}
	if cfg.ENS.Type == verifierTypeNoop {
		logger.Warn().Msg("ens.type=noop — on-chain owner binding waived, NOT for production")
	}

	logger.Info().
		Str("tlPublicBaseURL", cfg.TLClient.PublicBaseURL).
		Str("tlBaseURL", cfg.TLClient.BaseURL).
		Msg("transparency log endpoints configured")

	// Auth.
	authProvider, err := buildAuth(ctx, cfg)
	if err != nil {
		return err
	}

	// Event bus.
	bus := eventbus.NewInMemoryBus(logger)

	// Discovery registry: composes the bundled ANS-family port.ProfileEmitter
	// adapters (ANS_TXT, ANS_DNSAID) the V2 register / verify-dns paths walk
	// to compute `dnsRecordsProvisioned[]`. Insertion order here pins the
	// canonical-bytes emission order for the §4.4.2 union case
	// (`[TXT×N, HTTPS, SVCB×N, badge, TLSA]`).
	discoveryReg, err := service.NewDefaultProfileRegistry(cfg.TLClient.PublicBaseURL)
	if err != nil {
		return fmt.Errorf("init discovery registry: %w", err)
	}
	if err := assertRegistryDomainCoherence(discoveryReg); err != nil {
		return fmt.Errorf("discovery registry coherence: %w", err)
	}
	logger.Info().
		Strs("profiles", profileIDStrings(discoveryReg.IDs())).
		Msg("discovery registry ready")

	// One TL client serves both seal-before-success lanes — agent
	// ACTIVATION (verify-dns) and identity ops. Both seal SYNCHRONOUSLY
	// (design §5.6.1; ANS-1 §12.3 for agents): the event is durable in the
	// log before the operation reports success, so neither rides the
	// outbox. A disabled TL client leaves the sealer nil and both lanes
	// fail closed with TL_UNAVAILABLE — there is no "seal later" mode for
	// an ACTIVE transition. (Revocation still rides the async outbox; the
	// worker below holds its own client.)
	//
	// The sealer is kept as a concrete *tlclient.Client and only assigned
	// into the interfaces when non-nil, so the services' `sealer == nil`
	// fail-closed checks aren't defeated by a typed-nil interface.
	var tlSealer *tlclient.Client
	if !cfg.TLClient.Disabled {
		tlSealer = tlclient.New(cfg.TLClient.BaseURL, cfg.TLClient.APIKey, cfg.TLClient.Timeout).WithLogger(logger)
	} else {
		logger.Warn().Msg("TL client disabled — agent activation and identity verify/revoke/link operations will fail with TL_UNAVAILABLE (seal-before-success)")
	}

	// Services.
	regSvc := service.NewRegistrationService(
		agents, endpoints, certsStore, byoc, renewals, validator, identityCA, bus, outbox, db, discoveryReg,
	).WithSigner(service.EventSigner{
		KeyManager: km,
		KeyID:      signerKeyID,
		RaID:       cfg.Signer.RaID,
	}).WithDNSVerifier(dnsVerifier).
		WithHTTPChallengeVerifier(challenge.NewHTTPVerifier()).
		WithServerCertificateIssuer(serverCA).
		WithTLPublicBaseURL(cfg.TLClient.PublicBaseURL).
		WithLogger(logger)
	if tlSealer != nil {
		regSvc = regSvc.WithAgentSealer(tlSealer)
	}

	// Events feed service — projects delivered outbox rows into the
	// public agent-events stream.
	eventsSvc := service.NewEventsService(feedStore)

	// Verified identities — the "who" behind the agents. Shares the
	// producer signer and the TL sealer with the registration service:
	// one RA, one producer identity on every TL lane.
	var identitySealer service.IdentityEventSealer
	if tlSealer != nil {
		identitySealer = tlSealer
	}
	identitySvc := service.NewIdentityService(
		identityStore, identityLinks, agents, didResolver, identitySealer, leiVerifier, ensVerifier, db,
	).WithSigner(service.EventSigner{
		KeyManager: km,
		KeyID:      signerKeyID,
		RaID:       cfg.Signer.RaID,
	}).WithChallengeTTL(cfg.Identity.ChallengeTTL).
		WithRegisterRateLimit(cfg.Identity.RegisterRateLimit).
		WithLinkRateLimit(cfg.Identity.LinkRateLimit).
		WithSealTimeout(cfg.Identity.SealTimeout).
		WithLogger(logger)

	// HTTP.
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	// middleware.RealIP is deliberately NOT wired: chi 5.3 deprecates it
	// as IP-spoofable (it trusts X-Forwarded-For / X-Real-IP regardless
	// of whether a proxy set them), and nothing in this service reads
	// RemoteAddr — no request logger, no rate limiter, no IP audit.
	r.Use(middleware.Timeout(30 * time.Second))
	// Stop browsers/proxies from MIME-sniffing responses away from
	// their declared Content-Type. Cheap defense-in-depth; matters most
	// on the anonymous /v1/agents/events feed, which serves
	// attacker-influenceable JSON (agent-supplied display names, URLs)
	// to unauthenticated clients.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			next.ServeHTTP(w, req)
		})
	})
	r.Use(middleware.AllowContentType("application/json"))
	r.Use(authProvider.Middleware())

	// Admin routes (no auth).
	r.Get("/v2/admin/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	r.Get("/v2/admin/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})

	// Registration (no ownership middleware — POST creates a new agent
	// and the caller must be able to register their own).
	regH := handler.NewRegistrationHandler(regSvc, logger)
	r.Post("/v2/ans/agents", regH.Register)

	// Agent-scoped routes — ownership middleware gates every one. The
	// middleware loads the agent, checks OwnerID == Identity.Subject,
	// and attaches the loaded agent to the request context. Read
	// routes (GET) 404 on not-owned to hide existence; write routes
	// (POST) 403 so authenticated operators understand it's an
	// authorization failure (spec §26, §370).
	lifeH := handler.NewLifecycleHandler(regSvc, logger).WithIdentityViews(identitySvc)
	r.Get("/v2/ans/agents", lifeH.List)

	readOwnership := ramiddleware.ReadOwnership(agents)
	writeOwnership := ramiddleware.WriteOwnership(agents)

	r.With(readOwnership).Get("/v2/ans/agents/{agentId}", lifeH.Detail)

	// AI Catalog (owner-scoped, read-only). The bare CatalogEntry is the
	// registrant's own view of how their agent appears in a catalog; it
	// is NOT public — the crawlable surface is the population export
	// (later slice) and the AHP-published well-known document.
	catH := handler.NewCatalogHandler(regSvc, logger)
	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/catalog-entry", catH.CatalogEntry)
	// Host-complete AI Catalog document (the file the AHP publishes at
	// /.well-known/ai-catalog.json). Owner-scoped, served as
	// application/ai-catalog+json with ETag/304.
	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/ai-catalog", catH.HostCatalog)

	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/certificates/identity", lifeH.GetIdentityCerts)
	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/certificates/server", lifeH.GetServerCerts)
	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/csrs/{csrId}/status", lifeH.GetCSRStatus)

	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/verify-acme", lifeH.VerifyACME)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/verify-dns", lifeH.VerifyDNS)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/revoke", lifeH.Revoke)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/certificates/identity", lifeH.SubmitIdentityCSR)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/certificates/server", lifeH.SubmitServerCSR)

	// Server certificate renewal routes.
	r.With(readOwnership).Get("/v2/ans/agents/{agentId}/certificates/server/renewal", lifeH.GetServerCertRenewal)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/certificates/server/renewal", lifeH.SubmitServerCertRenewal)
	r.With(writeOwnership).Delete("/v2/ans/agents/{agentId}/certificates/server/renewal", lifeH.CancelServerCertRenewal)
	r.With(writeOwnership).Post("/v2/ans/agents/{agentId}/certificates/server/renewal/verify-acme", lifeH.VerifyRenewalACME)

	// Verified-identity routes (V2 only — the V1 lane is frozen).
	// Ownership is enforced inside the IdentityService (reads hide
	// existence with 404, writes split 404/403) because the owner
	// gate is the link mechanism's security boundary and the service
	// loads the aggregate anyway.
	idH := handler.NewIdentityHandler(identitySvc)
	r.Post("/v2/ans/identities", idH.Register)
	r.Get("/v2/ans/identities", idH.List)
	r.Get("/v2/ans/identities/{identityId}", idH.Detail)
	r.Put("/v2/ans/identities/{identityId}", idH.Rotate)
	r.Post("/v2/ans/identities/{identityId}/verify-control", idH.VerifyControl)
	r.Post("/v2/ans/identities/{identityId}/revoke", idH.Revoke)
	r.Post("/v2/ans/identities/{identityId}/links", idH.Link)
	r.Delete("/v2/ans/identities/{identityId}/links/{agentId}", idH.Unlink)

	// V1 RA surface — byte-for-byte parity with the reference V1 API
	// spec. Shares the same RegistrationService as the V2 routes;
	// only the DTO marshalling + TL-emit schema version differ. See
	// `internal/ra/handler/v1registration.go` and siblings.
	v1regH := handler.NewV1RegistrationHandler(regSvc, logger)
	r.Post("/v1/agents/register", v1regH.Register)
	r.With(readOwnership).Get("/v1/agents/{agentId}", v1regH.Detail)

	// V1 lifecycle (verify-acme, verify-dns, revoke). V1 TL emits
	// AGENT_REGISTERED on successful verify-dns and AGENT_REVOKED on
	// revoke — the two terminal leaves V1 agents ever receive.
	v1lifeH := handler.NewV1LifecycleHandler(regSvc, logger)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/verify-acme", v1lifeH.VerifyACME)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/verify-dns", v1lifeH.VerifyDNS)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/revoke", v1lifeH.Revoke)

	// Public agent-events feed. Anonymous via an EXACT-path exemption
	// in buildAuth (WithAnonymousExactPath("/v1/agents/events")). The
	// exemption matches only this exact path — not children, and not
	// same-prefix siblings — because chi backtracks
	// /v1/agents/events/<x> onto the authenticated
	// /v1/agents/{agentId}/<x> routes (agentId="events"); a prefix
	// exemption would silently disable auth for those write siblings.
	// chi prefers the static `events` segment over the {agentId}
	// wildcard, so the GET below does not clash with
	// /v1/agents/{agentId}.
	v1eventsH := handler.NewV1EventsHandler(eventsSvc, logger)
	r.Get("/v1/agents/events", v1eventsH.List)

	// V1 certificate operations. DTOs reuse V2 types (reference spec
	// shares the schemas); only the URL prefix differs.
	v1certH := handler.NewV1CertificatesHandler(regSvc, logger)
	r.With(readOwnership).Get("/v1/agents/{agentId}/certificates/identity", v1certH.GetIdentityCerts)
	r.With(readOwnership).Get("/v1/agents/{agentId}/certificates/server", v1certH.GetServerCerts)
	r.With(readOwnership).Get("/v1/agents/{agentId}/csrs/{csrId}/status", v1certH.GetCSRStatus)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/certificates/identity", v1certH.SubmitIdentityCSR)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/certificates/server", v1certH.SubmitServerCSR)

	// V1 server-cert renewal routes.
	v1renH := handler.NewV1RenewalHandler(regSvc, logger)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/certificates/server/renewal", v1renH.SubmitServerCertRenewal)
	r.With(readOwnership).Get("/v1/agents/{agentId}/certificates/server/renewal", v1renH.GetServerCertRenewal)
	r.With(writeOwnership).Delete("/v1/agents/{agentId}/certificates/server/renewal", v1renH.CancelServerCertRenewal)
	r.With(writeOwnership).Post("/v1/agents/{agentId}/certificates/server/renewal/verify-acme", v1renH.VerifyRenewalACME)

	// /docs — Swagger UI + embedded OpenAPI spec. Anonymous (see
	// buildAuth above). Operators who don't want docs exposed in
	// prod can drop this Mount call.
	docsui.Mount(r, docsui.SpecRA)

	// Outbox worker: drains outbox_events to the TL in the background.
	// Disabled-by-config skips starting it (e.g., when operators run
	// the worker as a separate process).
	var workerCancel context.CancelFunc
	if !cfg.TLClient.Disabled {
		tlc := tlclient.New(cfg.TLClient.BaseURL, cfg.TLClient.APIKey, cfg.TLClient.Timeout)
		worker := raoutbox.NewWorker(outbox, tlc, logger, raoutbox.Options{
			BatchSize:    cfg.TLClient.BatchSize,
			PollInterval: cfg.TLClient.PollInterval,
			MaxBackoff:   cfg.TLClient.MaxBackoff,
		})
		var wctx context.Context
		wctx, workerCancel = context.WithCancel(ctx)
		go func() { _ = worker.Run(wctx) }()
		logger.Info().
			Str("tlBaseURL", cfg.TLClient.BaseURL).
			Dur("pollInterval", cfg.TLClient.PollInterval).
			Msg("outbox worker started")
	} else {
		logger.Warn().Msg("outbox worker disabled — events will accumulate in the outbox_events table")
	}

	// Renewal expiry checker: sweeps pending renewals whose validation
	// window has elapsed and flips them to FAILED. Mirrors the
	// reference RA's `RenewalExpiryCheckJob`. Cadence is hard-coded
	// to 5 min — short enough that a failed renewal isn't listed as
	// PENDING for more than a few minutes, long enough that the DB
	// activity is negligible.
	expctx, expCancel := context.WithCancel(ctx)
	go service.RunExpiryChecker(expctx, renewals, certsStore, logger, service.ExpiryCheckerOptions{
		Interval: 5 * time.Minute,
	})
	// Registration-side twin: PENDING_VALIDATION registrations whose
	// challenge window lapsed flip to EXPIRED, per the spec's
	// "not cancellable and will auto-expire" contract.
	go service.RunAgentExpiryChecker(expctx, agents, logger, service.ExpiryCheckerOptions{
		Interval: 5 * time.Minute,
	})
	defer expCancel()

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	logger.Info().Str("addr", addr).Msg("listening")
	// Hardened timeouts:
	//   - ReadHeaderTimeout caps slowloris-style header dribbling.
	//   - WriteTimeout > the 30s chi middleware.Timeout wired on the
	//     router above, so chi gets the chance to write a clean 503
	//     before the server drops the connection on a slow
	//     handler/client.
	//   - IdleTimeout caps how long an idle keep-alive connection
	//     can sit on the runner; pairs with HTTP/1.1 connection reuse
	//     for SDK clients while keeping a hard ceiling.
	//   - MaxHeaderBytes is set explicitly (Go's default is 1MiB) so
	//     it shows up in audits.
	srv := &http.Server{
		Addr:              addr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info().Msg("shutting down")
		if workerCancel != nil {
			workerCancel()
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if workerCancel != nil {
			workerCancel()
		}
		return err
	}
}

// buildIdentityCA builds the self-signed identity CA. When
// ca.self.aws-kms is configured, the CA's root key stays in AWS KMS
// and only root.crt is stored in the data dir.
func buildIdentityCA(ctx context.Context, cfg *config.CASelf, logger zerolog.Logger) (*cert.SelfCA, error) {
	var opts []cert.SelfCAOption
	if cfg.AWSKMS != nil {
		client, err := keymanager.NewAWSKMSClient(ctx, cfg.AWSKMS.Region)
		if err != nil {
			return nil, err
		}
		signerOpts := []keymanager.AWSKMSRootSignerOption{keymanager.WithAWSKMSRootSignerLogger(logger)}
		if cfg.AWSKMS.Timeout > 0 {
			signerOpts = append(signerOpts, keymanager.WithAWSKMSRootSignerTimeout(cfg.AWSKMS.Timeout))
		}
		signer, err := keymanager.NewAWSKMSRootSigner(ctx, client, cfg.AWSKMS.KeyARN, signerOpts...)
		if err != nil {
			return nil, err
		}
		opts = append(opts, cert.WithRootSigner(signer))
		logger.Info().Str("kmsKeyArn", cfg.AWSKMS.KeyARN).Msg("identity CA root key held in AWS KMS")
	}
	return cert.NewSelfCA(cfg.DataDir, cfg.Org, cfg.ValidityDays, opts...)
}

// keyManager is the configured key manager, including the EnsureKey
// call run makes at startup.
type keyManager interface {
	port.KeyManager
	EnsureKey(ctx context.Context, keyID, algorithm string) (string, error)
}

// buildKeyManager builds the key manager selected by keys.type.
func buildKeyManager(ctx context.Context, k config.Keys, logger zerolog.Logger) (keyManager, error) {
	if k.Type == "aws-kms" {
		client, err := keymanager.NewAWSKMSClient(ctx, k.AWSKMS.Region)
		if err != nil {
			return nil, err
		}
		opts := []keymanager.AWSKMSOption{keymanager.WithAWSKMSLogger(logger)}
		if k.AWSKMS.Timeout > 0 {
			opts = append(opts, keymanager.WithAWSKMSTimeout(k.AWSKMS.Timeout))
		}
		km, err := keymanager.NewAWSKMSKeyManager(client, k.AWSKMS.Keys, opts...)
		if err != nil {
			return nil, err
		}
		logger.Info().Str("region", client.Options().Region).Int("keys", len(k.AWSKMS.Keys)).Msg("AWS KMS key manager ready")
		return km, nil
	}
	km, err := keymanager.NewFileKeyManager(k.File.Path)
	if err != nil {
		return nil, err
	}
	return km, nil
}

// buildLogger configures zerolog per cfg.
func buildLogger(cfg config.Log) zerolog.Logger {
	level, err := zerolog.ParseLevel(cfg.Level)
	if err != nil {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)

	if cfg.Format == "text" {
		// zerolog encourages mutating its package-level Logger so
		// libraries that import `log` see the configured one.
		log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}). //nolint:reassign // zerolog package-Logger pattern
														With().Timestamp().Logger()
	} else {
		log.Logger = zerolog.New(os.Stderr).With().Timestamp().Logger() //nolint:reassign // zerolog package-Logger pattern
	}
	return log.Logger
}

// buildAuth selects and configures the AuthProvider.
func buildAuth(ctx context.Context, cfg *config.RAConfig) (providerWithAnonymous, error) {
	switch strings.ToLower(cfg.Auth.Type) {
	case "static":
		return auth.NewStaticProvider(
			cfg.Auth.Static.APIKey,
			auth.WithAPISecret(cfg.Auth.Static.APISecret),
			auth.WithAnonymousPath("/v2/admin/health"),
			auth.WithAnonymousPath("/v2/admin/ready"),
			auth.WithAnonymousPath("/docs"),
			// Public agent-events feed. EXACT match — a subtree
			// exemption here would also exempt /v1/agents/events/revoke,
			// which chi backtracks onto the authenticated
			// /v1/agents/{agentId}/revoke route (agentId="events"),
			// silently disabling auth for an existing write sibling.
			auth.WithAnonymousExactPath("/v1/agents/events"),
		), nil
	case "oidc":
		return auth.NewOIDCProvider(
			ctx,
			cfg.Auth.OIDC.IssuerURL,
			cfg.Auth.OIDC.Audience,
			cfg.Auth.OIDC.ClientID,
			auth.WithOIDCAnonymousPath("/v2/admin/health"),
			auth.WithOIDCAnonymousPath("/v2/admin/ready"),
			auth.WithOIDCAnonymousPath("/docs"),
			// Public agent-events feed. EXACT match — see the static
			// provider's WithAnonymousExactPath above for the
			// chi-backtracking rationale.
			auth.WithOIDCAnonymousExactPath("/v1/agents/events"),
			// Empty AdminGroups means no OIDC user is admin —
			// preserves prior behaviour for operators who haven't
			// opted in. Spreading nil/empty into a variadic is the
			// same as not calling the option at all.
			auth.WithAdminGroups(cfg.Auth.OIDC.AdminGroups...),
		)
	default:
		return nil, fmt.Errorf("unsupported auth type: %s", cfg.Auth.Type)
	}
}

// providerWithAnonymous is satisfied by both auth.StaticProvider and
// auth.OIDCProvider since they share Middleware().
type providerWithAnonymous interface {
	Middleware() func(http.Handler) http.Handler
}

// assertRegistryDomainCoherence verifies the discovery registry's
// wired profiles are exactly the set domain advertises as valid via
// domain.ValidDiscoveryProfiles(). Drift in either direction is a
// startup misconfig: registry-only profile means request-side validation
// rejects it (operator error noise); domain-only profile means
// applyDiscoveryProfiles accepts a value verify-dns can never satisfy
// (silent broken-by-omission). Both fail server start.
// profileIDStrings converts the registry's typed profile IDs to the
// plain strings the startup readiness log line wants.
func profileIDStrings(ids []domain.DiscoveryProfile) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

func assertRegistryDomainCoherence(reg port.ProfileRegistry) error {
	registryIDs := make(map[string]bool)
	for _, id := range reg.IDs() {
		registryIDs[string(id)] = true
	}
	domainIDs := make(map[string]bool)
	for _, s := range domain.ValidDiscoveryProfiles() {
		domainIDs[s] = true
	}
	// Build the drift lists by iterating the source slices (not the
	// maps) so the error output is deterministic — reproducible failures
	// matter when this trips at server start. The maps above stay for the
	// O(1) cross-membership tests.
	var registryOnly, domainOnly []string
	for _, id := range reg.IDs() {
		if !domainIDs[string(id)] {
			registryOnly = append(registryOnly, string(id))
		}
	}
	for _, s := range domain.ValidDiscoveryProfiles() {
		if !registryIDs[s] {
			domainOnly = append(domainOnly, s)
		}
	}
	if len(registryOnly) > 0 || len(domainOnly) > 0 {
		return fmt.Errorf("drift between registry.IDs() and domain.ValidDiscoveryProfiles(): registry-only=%v, domain-only=%v",
			registryOnly, domainOnly)
	}
	return nil
}

// buildServerIssuer builds the configured server certificate issuer.
// Config validation has already checked the per-type required fields.
func buildServerIssuer(s *config.CAServer, logger zerolog.Logger) (port.ServerCertificateIssuer, error) {
	if s.IsACME() {
		issuer, err := cert.NewACMEIssuer(s.ACME.DirectoryURL, s.ACME.Email, s.ACME.DataDir, cert.WithLogger(logger))
		if err != nil {
			return nil, fmt.Errorf("init acme issuer: %w", err)
		}
		logger.Info().
			Str("directoryURL", s.ACME.DirectoryURL).
			Str("dataDir", s.ACME.DataDir).
			Msg("ACME issuer ready — serverCsrPEM path enabled (provider-issued certs)")
		return issuer, nil
	}
	sca, err := cert.NewServerSelfCA(s.DataDir, s.Org, s.ValidityDays)
	if err != nil {
		return nil, fmt.Errorf("init server ca: %w", err)
	}
	logger.Info().
		Str("dataDir", s.DataDir).
		Str("org", s.Org).
		Int("validityDays", s.ValidityDays).
		Msg("server CA ready — serverCsrPEM path enabled")
	return sca, nil
}

// selectDNSVerifier returns the configured DNS adapter. Returns a
// port.DNSVerifier so the service layer can wire it directly.
//
// For "lookup" the optional `dns.server` config points the verifier
// at a specific nameserver — used by the demo's bundled `ans-dns`
// dev server and by operators who front ANS with their own
// authoritative nameserver. An empty string falls back to the OS
// resolver.
func selectDNSVerifier(cfg *config.RAConfig) port.DNSVerifier {
	switch cfg.DNS.Type {
	case "lookup":
		opts := []dns.LookupOption{}
		if cfg.DNS.Server != "" {
			opts = append(opts, dns.WithServer(cfg.DNS.Server))
		}
		return dns.NewLookupVerifier(opts...)
	default:
		return dns.NewNoopVerifier()
	}
}

// selectDIDResolver returns the configured did:web resolver adapter —
// the identity surface's analog of selectDNSVerifier. "web" performs
// the hardened HTTPS fetch (WebPKI + SSRF dialer guards); the default
// "noop" synthesizes documents from the submitted proofs' embedded
// keys for self-contained local development.
func selectDIDResolver(cfg *config.RAConfig, logger zerolog.Logger) port.DIDResolver {
	switch cfg.Identity.Resolver.Type {
	case "web":
		return didresolver.NewWebResolver(didresolver.WithLogger(logger))
	default:
		return didresolver.NewNoopResolver()
	}
}

// selectLEIVerifier returns the configured vLEI control verifier — the
// lei kind's analog of selectDIDResolver. "verifier" is the hardened
// HTTP client for an internal vlei-verifier (config-validated base
// URL); "noop" performs structural-only qb64 checks and waives both
// the GLEIF authorization binding and the cryptographic signature
// check; the default "off" returns nil, leaving the lei kind
// unregistered (recognized values then fail IDENTIFIER_KIND_UNSUPPORTED).
func selectLEIVerifier(cfg *config.RAConfig, logger zerolog.Logger) port.LEIControlVerifier {
	switch cfg.VLEI.Type {
	case "verifier":
		opts := []leiverifier.VerifierOption{leiverifier.WithLogger(logger)}
		if cfg.VLEI.PresentTimeout > 0 {
			opts = append(opts, leiverifier.WithTimeout(cfg.VLEI.PresentTimeout))
		}
		return leiverifier.NewVerifier(cfg.VLEI.BaseURL, opts...)
	case verifierTypeNoop:
		return leiverifier.NewNoop()
	default: // "off"
		return nil
	}
}

// selectENSVerifier returns the configured ens control verifier — the
// ens kind's analog of selectLEIVerifier. "rpc" is the real adapter
// (UniversalHelper.findExactOwner over a pinned JSON-RPC endpoint, no
// CCIP-Read, ERC-1271 for contract-account owners); "noop" verifies the
// account signature but waives the on-chain owner binding; the default
// "off" returns a nil interface, leaving the ens kind unregistered
// (recognized values then fail IDENTIFIER_KIND_UNSUPPORTED).
//
// For "rpc" the endpoint's chain id is checked at startup: a mismatch
// with ens.chain-id is a fatal misconfiguration, while an unreachable
// endpoint only warns — the check is retried before the first read.
func selectENSVerifier(cfg *config.RAConfig, logger zerolog.Logger) (port.ENSControlVerifier, error) {
	switch cfg.ENS.Type {
	case "rpc":
		helper := cfg.ENS.EffectiveUniversalHelper()
		v, err := ensverifier.NewRPC(cfg.ENS.RPCURL, cfg.ENS.ChainID, helper, ensverifier.WithLogger(logger))
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), ensStartupCheckTimeout)
		defer cancel()
		if err := v.CheckChain(ctx); err != nil {
			if errors.Is(err, ensverifier.ErrChainIDMismatch) {
				return nil, err
			}
			logger.Warn().Err(err).Msg("ens rpc endpoint unreachable at startup; chain id check deferred to first use")
		}
		logger.Info().Uint64("chainId", cfg.ENS.ChainID).Str("universalHelper", helper).
			Msg("ens rpc verifier configured")
		return v, nil
	case verifierTypeNoop:
		return ensverifier.NewNoop(cfg.ENS.ChainID), nil
	default: // "off" or empty — kind disabled
		// A nil verifier with no error is the intended "not configured"
		// signal: newControlVerifiers leaves the kind unregistered, so a
		// recognized .eth value returns IDENTIFIER_KIND_UNSUPPORTED. This
		// mirrors selectLEIVerifier's nil return for the off case.
		//nolint:nilnil // nil verifier + nil error is the deliberate "kind disabled" signal
		return nil, nil
	}
}
