// Package neonapiratelimiter implements GCRA rate limiting based
// middleware with a Redis data store.
package neonapiratelimiter

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/tink-crypto/tink-go/v2/daead"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/tink"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/ip"
	"github.com/traefik/traefik/v3/pkg/middlewares"
	"github.com/vulcand/oxy/v2/utils"
)

const (
	typeName               = "NeonAPIRateLimiterType"
	redisClThrottleCmd     = "CL.THROTTLE"
	redisThrottleKeyPrefix = "traefik:throttle"
	redisAPITokenKeyPrefix = "traefik:token"
	// redisSharedThrottleKeyPrefix is outside of redisThrottleKeyPrefix, so that no request source
	// can collide with the shared rate limit keys.
	redisSharedThrottleKeyPrefix = "traefik:throttle-shared"
	// The shared rate limits use distinct keys, as the public and token rate limits have different
	// parameters.
	sharedPublicThrottleKey = "public"
	sharedTokenThrottleKey  = "token"
	// maxTokenCacheTTL bounds how long a verified API token is trusted without asking the auth
	// service again.
	maxTokenCacheTTL = 24 * time.Hour
	// redisVerifiedTokenValue is cached for a token verified by the auth service: only the
	// existence of its key matters, as the scopes are read from the token itself.
	redisVerifiedTokenValue = "1"
)

// Environment variables that can be utilized instead of or to override values read from the
// dynamic, kubernetes CRD configurations. These are also in place for utilization within
// kubernetes, where the auto generated CRDs for this middleware exclude any sensitive values when
// serializing to JSON so that they are not exposed within the UI dashboard.
var (
	envRedisUsername          = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_USERNAME")
	envRedisPass              = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_PASS")
	envRedisStorageTinkKeyset = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_STORAGE_TINK_KEYSET")
	envRedisTlsCa             = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_TLS_CA")
	envRedisTlsCert           = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_TLS_CERT")
	envRedisTlsKey            = os.Getenv("TRAEFIK_MIDDLEWARES_NEONAPIRATELIMITER_REDIS_TLS_KEY")
)

// Redis clients are shared by the middleware instances with the same connection settings. The
// middleware is rebuilt on every configuration reload, and there is no hook to close the client of
// the previous instance, so a client per instance would leak connections.
var (
	redisClientsMu sync.Mutex
	redisClients   = make(map[redisClientKey]*redis.Client)
)

var tokenSignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.HS256}

// redisClientKey identifies a Redis client by its resolved connection settings.
type redisClientKey struct {
	addr     string
	username string
	password string
	db       int
	useTLS   bool
	tls      redisTLSSettings
}

// redisTLSSettings holds the resolved TLS settings, with the CA, certificate and key contents
// rather than their paths, so that a rotated file results in a new client.
type redisTLSSettings struct {
	verify bool
	ca     string
	cert   string
	key    string
}

// neonRateLimiterRedisInterface is the subset of the Redis client used by the middleware, allowing
// it to be mocked in tests.
type neonRateLimiterRedisInterface interface {
	Get(ctx context.Context, key string) *redis.StringCmd
	Set(ctx context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd
	Process(ctx context.Context, cmd redis.Cmder) error
}

type neonAPIRateLimiterRedisStorage struct {
	encrypt          bool
	encryptKeyset    *keyset.Handle
	encryptPrimitive tink.DeterministicAEAD
}

type neonAPIRateLimiterRedis struct {
	keyPrefix string
	client    neonRateLimiterRedisInterface
	storage   *neonAPIRateLimiterRedisStorage
	tracing   bool
	address   string
	port      int
}

// setClient sets the Redis client, wrapped to trace the commands when enabled.
func (r *neonAPIRateLimiterRedis) setClient(client neonRateLimiterRedisInterface) {
	if r.tracing {
		client = &tracingRedis{next: client, address: r.address, port: r.port}
	}
	r.client = client
}

// A rate limit definition.
type rateLimit struct {
	burst  int64
	rate   int64
	period int64
	weight int64
}

// neonAPIRateLimiter implements GCRA rate limiting based middleware with a Redis data store.
type neonAPIRateLimiter struct {
	name string

	defaultRateLimit rateLimit

	applyTokenRateLimit bool
	tokenRateLimit      rateLimit

	strictRateLimit bool

	tokenHeader     string
	tokenQueryParam string

	requestMethodsPassthrough map[string]bool

	sourceMatcher utils.SourceExtractor
	whiteLister   *ip.Checker
	strategy      ip.Strategy

	next http.Handler

	scopes *dynamic.NeonAPIRateLimitScopes

	redis *neonAPIRateLimiterRedis

	authService *dynamic.NeonAPIRateLimitAuthService
	httpClient  *http.Client
}

type throttleResult struct {
	limit      bool
	totalLimit int64
	remaining  int64
	retryAfter int64
	reset      int64
}

type tokenClaims struct {
	scopes string
	// expiry is zero when the token has no expiration.
	expiry time.Time
}

type apiTokenResult struct {
	unlimited        bool
	limit            bool
	rateLimit        rateLimit
	throttleRedisKey string
	useSourceKey     bool
}

type scopeLevel int

const (
	scopeLevelNone scopeLevel = iota
	scopeLevelLimited
	scopeLevelUnlimited
)

type rateLimitResponse struct {
	Message string `json:"message"`
}

// Validates the dynamic configuration for the middleware.
func validateConfig(config dynamic.NeonAPIRateLimit) bool {
	if config.Redis == nil || config.AuthService == nil {
		return false
	}
	hasRedis := config.Redis.Host != "" &&
		(config.Redis.Password != "" || envRedisPass != "")
	if !hasRedis {
		return false
	}
	hasAuthService := config.AuthService.ServiceUrl != "" &&
		config.AuthService.TokenVerifyEndpoint != ""
	if !hasAuthService {
		return false
	}
	if config.Redis.UseTls {
		if config.Redis.Tls == nil {
			return false
		}
		if config.Redis.Tls.UseMTls {
			invalidDynamicConf := config.Redis.Tls.Cert == "" || config.Redis.Tls.Key == ""
			invalidEnvConf := envRedisTlsCert == "" || envRedisTlsKey == ""
			if invalidDynamicConf && invalidEnvConf {
				return false
			}
		}
	}
	return true
}

// New returns a rate limiter middleware.
func New(
	ctx context.Context,
	next http.Handler,
	config dynamic.NeonAPIRateLimit,
	name string,
) (http.Handler, error) {
	logger := middlewares.GetLogger(ctx, name, typeName)
	logger.Debug().Msg("Creating middleware")
	rl, err := newNeonAPIRateLimiter(ctx, next, config, name)
	if err != nil {
		return nil, err
	}
	client, err := sharedRedisClient(config.Redis)
	if err != nil {
		logger.Error().Err(err).Msg("failed to initialize Redis client")
		return nil, err
	}
	rl.redis.setClient(client)
	return rl, nil
}

// newNeonAPIRateLimiter builds the middleware without its Redis client, so that tests can provide a
// mock.
func newNeonAPIRateLimiter(
	ctx context.Context,
	next http.Handler,
	config dynamic.NeonAPIRateLimit,
	name string,
) (*neonAPIRateLimiter, error) {
	logger := middlewares.GetLogger(ctx, name, typeName)
	ctxLog := logger.WithContext(ctx)
	validConfig := validateConfig(config)
	if !validConfig {
		return nil, errors.New("failed to validate neonAPIRateLimiter middleware config")
	}
	if config.SourceCriterion == nil ||
		config.SourceCriterion.IPStrategy == nil &&
			config.SourceCriterion.RequestHeaderName == "" && !config.SourceCriterion.RequestHost {
		config.SourceCriterion = &dynamic.SourceCriterion{
			IPStrategy: &dynamic.IPStrategy{},
		}
	}
	// The token header as the source would put the raw token in the throttle keys, bypassing the
	// storage encryption, and would let clients pick their own public rate limit by sending any
	// value.
	if config.SourceCriterion.RequestHeaderName != "" &&
		strings.EqualFold(config.SourceCriterion.RequestHeaderName, config.TokenHeader) {
		return nil, fmt.Errorf(
			"source criterion request header %q cannot be the token header",
			config.SourceCriterion.RequestHeaderName,
		)
	}
	sourceMatcher, err := middlewares.GetSourceExtractor(ctxLog, config.SourceCriterion)
	if err != nil {
		return nil, err
	}
	// If defined with an IPStrategy will identify white listed IPs from source range.
	var checker *ip.Checker
	var strategy ip.Strategy
	if config.SourceCriterion.IPStrategy != nil && len(config.SourceRange) > 0 {
		checker, err = ip.NewChecker(config.SourceRange)
		if err != nil {
			return nil, fmt.Errorf("cannot parse source range: %w", err)
		}
		strategy, err = config.SourceCriterion.IPStrategy.Get()
		if err != nil {
			return nil, fmt.Errorf("cannot get source range IP strategy: %w", err)
		}
	}
	burst := config.Burst
	if burst <= 0 {
		burst = 1
	}
	rate := config.Rate
	if rate <= 0 {
		rate = 1
	}
	period := config.Period
	if period <= 0 {
		period = 1
	}
	weight := config.Weight
	if weight <= 0 {
		weight = 1
	}
	tokenBurst := config.TokenBurst
	if tokenBurst <= 0 {
		tokenBurst = 1
	}
	tokenRate := config.TokenRate
	if tokenRate <= 0 {
		tokenRate = 1
	}
	tokenPeriod := config.TokenPeriod
	if tokenPeriod <= 0 {
		tokenPeriod = 1
	}
	tokenWeight := config.TokenWeight
	if tokenWeight <= 0 {
		tokenWeight = 1
	}
	requestMethodsPassthrough := make(map[string]bool)
	if len(config.RequestMethodsPassthrough) > 0 {
		for _, method := range config.RequestMethodsPassthrough {
			if _, hasMethod := requestMethodsPassthrough[method]; !hasMethod {
				switch strings.ToUpper(method) {
				case http.MethodConnect:
					fallthrough
				case http.MethodDelete:
					fallthrough
				case http.MethodGet:
					fallthrough
				case http.MethodHead:
					fallthrough
				case http.MethodOptions:
					fallthrough
				case http.MethodPatch:
					fallthrough
				case http.MethodPost:
					fallthrough
				case http.MethodPut:
					fallthrough
				case http.MethodTrace:
					requestMethodsPassthrough[strings.ToUpper(method)] = true
				default:
					logger.Warn().
						Msgf("failed to parse request method passthrough value: [%s]", method)
				}
			}
		}
	}
	storage, err := initRedisStorage(config.Redis.Storage, logger)
	if err != nil {
		logger.Error().Err(err).Msg("failed to initialize Redis storage config")
		return nil, err
	}
	scopes := config.Scopes
	if scopes == nil {
		scopes = &dynamic.NeonAPIRateLimitScopes{}
	}
	// A scope name outside of the prefix filter would never match, silently applying the public
	// rate limit to the tokens with that scope.
	for _, name := range []string{
		scopes.ServiceScopeName,
		scopes.RateScopeUnlimitedName,
		scopes.RateScopeLimitedName,
	} {
		if name != "" && !matchesScopePrefixFilter(scopes.PrefixFilter, name) {
			return nil, fmt.Errorf("scope name %q does not match the scope prefix filter", name)
		}
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	var transport http.RoundTripper = &http.Transport{
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		DialContext:         dialer.DialContext,
	}
	// The tracing is inside the retries, so that each attempt has its own span.
	if config.AuthService.Tracing {
		transport = &tracingRoundTripper{
			next:             transport,
			sensitiveHeaders: sensitiveHeaders(config.TokenHeader, config.AuthService.TokenHeader),
		}
	}
	httpClient := &http.Client{
		Timeout:   time.Second * 10,
		Transport: newRetryRoundTripper(transport, config.AuthService.Retry),
	}
	return &neonAPIRateLimiter{
		name: name,
		defaultRateLimit: rateLimit{
			burst:  burst,
			rate:   rate,
			period: period,
			weight: weight,
		},
		applyTokenRateLimit: config.ApplyTokenRateLimit,
		tokenRateLimit: rateLimit{
			burst:  tokenBurst,
			rate:   tokenRate,
			period: tokenPeriod,
			weight: tokenWeight,
		},
		strictRateLimit:           config.StrictRateLimit,
		tokenHeader:               config.TokenHeader,
		tokenQueryParam:           config.TokenQueryParam,
		requestMethodsPassthrough: requestMethodsPassthrough,
		next:                      next,
		sourceMatcher:             sourceMatcher,
		whiteLister:               checker,
		strategy:                  strategy,
		redis: &neonAPIRateLimiterRedis{
			keyPrefix: config.Redis.KeyPrefix,
			storage:   storage,
			tracing:   config.Redis.Tracing,
			address:   config.Redis.Host,
			port:      config.Redis.Port,
		},
		httpClient:  httpClient,
		scopes:      scopes,
		authService: config.AuthService,
	}, nil
}

// sharedRedisClient returns the Redis client for the given configuration, creating it when no
// client with the same connection settings exists.
func sharedRedisClient(config *dynamic.NeonAPIRateLimitRedis) (*redis.Client, error) {
	key := redisClientKey{
		addr:     fmt.Sprintf("%s:%d", config.Host, config.Port),
		username: cmp.Or(envRedisUsername, config.Username),
		password: cmp.Or(envRedisPass, config.Password),
		db:       config.Database,
		useTLS:   config.UseTls,
	}
	var tlsConfig *tls.Config
	if config.UseTls {
		var err error
		key.tls, err = resolveRedisTLSSettings(config.Tls)
		if err != nil {
			return nil, err
		}
		tlsConfig, err = newRedisTLSConfig(config.Host, key.tls)
		if err != nil {
			return nil, err
		}
	}
	redisClientsMu.Lock()
	defer redisClientsMu.Unlock()
	if client, ok := redisClients[key]; ok {
		return client, nil
	}
	client := redis.NewClient(&redis.Options{
		Addr:         key.addr,
		Username:     key.username,
		Password:     key.password,
		DB:           key.db,
		TLSConfig:    tlsConfig,
		DialTimeout:  10 * time.Second,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		MinIdleConns: 5,
	})
	redisClients[key] = client
	return client, nil
}

func resolveRedisTLSSettings(config *dynamic.NeonAPIRateLimitRedisTls) (redisTLSSettings, error) {
	if config == nil {
		config = &dynamic.NeonAPIRateLimitRedisTls{}
	}
	var settings redisTLSSettings
	var err error
	settings.ca, err = readFileOrValue(cmp.Or(envRedisTlsCa, config.Ca))
	if err != nil {
		return redisTLSSettings{}, fmt.Errorf("failed to read Redis CA cert: %w", err)
	}
	// A configured CA is only useful when the server certificate is verified against it.
	settings.verify = settings.ca != ""
	if config.Verify != nil {
		settings.verify = *config.Verify
	}
	if config.UseMTls {
		settings.cert, err = readFileOrValue(cmp.Or(envRedisTlsCert, config.Cert))
		if err != nil {
			return redisTLSSettings{}, fmt.Errorf("failed to read Redis cert: %w", err)
		}
		settings.key, err = readFileOrValue(cmp.Or(envRedisTlsKey, config.Key))
		if err != nil {
			return redisTLSSettings{}, fmt.Errorf("failed to read Redis key: %w", err)
		}
	}
	return settings, nil
}

func newRedisTLSConfig(host string, settings redisTLSSettings) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: !settings.verify,
		ServerName:         host,
	}
	if settings.ca != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(settings.ca)) {
			return nil, errors.New("failed to parse Redis CA cert")
		}
		tlsConfig.RootCAs = roots
	}
	if settings.cert != "" || settings.key != "" {
		cert, err := tls.X509KeyPair([]byte(settings.cert), []byte(settings.key))
		if err != nil {
			return nil, fmt.Errorf("failed to initialize Redis client certs: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	return tlsConfig, nil
}

// readFileOrValue returns the content of the file named by value when it exists, or value itself,
// as the TLS settings accept either a file path or inline data.
func readFileOrValue(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if _, err := os.Stat(value); err != nil {
		return value, nil
	}
	data, err := os.ReadFile(value)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func initRedisStorage(
	config *dynamic.NeonAPIRateLimitRedisStorage,
	logger *zerolog.Logger,
) (*neonAPIRateLimiterRedisStorage, error) {
	if config == nil || !config.Encrypt {
		return &neonAPIRateLimiterRedisStorage{}, nil
	}
	keysetHandle, err := initRedisStorageConfig(config, logger)
	if err != nil {
		return nil, err
	}
	primitive, err := daead.New(keysetHandle)
	if err != nil {
		return nil, err
	}
	return &neonAPIRateLimiterRedisStorage{
		encrypt:          true,
		encryptKeyset:    keysetHandle,
		encryptPrimitive: primitive,
	}, nil
}

// Gets the tink keyset handle based on the configured keyset file or generates
// one when not found.
func initRedisStorageConfig(
	config *dynamic.NeonAPIRateLimitRedisStorage,
	logger *zerolog.Logger,
) (*keyset.Handle, error) {
	hasKeysetFile := false
	var appliedKeyset string
	if envRedisStorageTinkKeyset != "" {
		appliedKeyset = envRedisStorageTinkKeyset
	} else {
		appliedKeyset = config.Keyset
	}
	if _, err := os.Stat(appliedKeyset); err == nil {
		hasKeysetFile = true
	}
	var reader keyset.Reader
	if hasKeysetFile {
		// Keyset definition references a file, read from it.
		fileReader, err := os.Open(appliedKeyset)
		if err != nil {
			logger.Error().Err(err).Msg("failed to open tink keyset file")
			return nil, err
		}
		defer fileReader.Close()
		// Read the clear text keyset file and create handle.
		reader = keyset.NewJSONReader(fileReader)
	} else if appliedKeyset != "" {
		// Keyset definition references the raw data.
		reader = keyset.NewJSONReader(bytes.NewBufferString(appliedKeyset))
	} else {
		logger.Info().Msg("creating new tink keyset handle")
		// Create new DeterministicAEAD keyset if not found.
		keysetHandle, err := keyset.NewHandle(daead.AESSIVKeyTemplate())
		if err != nil {
			logger.Error().Err(err).Msg("failed to create tink keyset handle")
			return nil, err
		}
		// Write generated binary keyset data.
		buff := new(bytes.Buffer)
		binaryWriter := keyset.NewBinaryWriter(buff)
		insecurecleartextkeyset.Write(keysetHandle, binaryWriter)
		reader = keyset.NewBinaryReader(buff)
	}
	keysetHandle, err := insecurecleartextkeyset.Read(reader)
	if err != nil {
		logger.Error().Err(err).Msg("failed to read tink keyset")
		return nil, err
	}
	return keysetHandle, nil
}

func (rl *neonAPIRateLimiter) GetTracingInformation() (string, string) {
	return rl.name, typeName
}

func (rl *neonAPIRateLimiter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logger := middlewares.GetLogger(r.Context(), rl.name, typeName)
	ctx := logger.WithContext(r.Context())
	// Determine and apply white listed IPs.
	if rl.whiteLister != nil && rl.strategy != nil {
		detectedIP := rl.strategy.GetIP(r)
		if err := rl.whiteLister.IsAuthorized(detectedIP); err == nil {
			logger.Debug().Msgf("Identified white listed IP %s", detectedIP)
			rl.next.ServeHTTP(w, r)
			return
		}
	}
	if len(rl.requestMethodsPassthrough) > 0 {
		if rl.requestMethodsPassthrough[r.Method] {
			logger.Debug().Msgf("Identified request method passthrough request: [%s]", r.Method)
			rl.next.ServeHTTP(w, r)
			return
		}
	}
	// Determine and apply rate limit parameters based on token.
	apiTokenResult := rl.processToken(ctx, r, logger)
	// No rate limiting applied if unlimited.
	if apiTokenResult.unlimited {
		rl.next.ServeHTTP(w, r)
		return
	}
	appliedRateLimit := rl.defaultRateLimit
	appliedThrottleKey := ""
	useSourceKey := true
	if apiTokenResult.limit {
		appliedRateLimit = apiTokenResult.rateLimit
		appliedThrottleKey = apiTokenResult.throttleRedisKey
		useSourceKey = apiTokenResult.useSourceKey
	}
	if useSourceKey {
		source := rl.extractSource(r, logger)
		switch {
		case source != "":
			// In the case where we could determine the source of the request based on our
			// configured strategy, we apply the rate limiting based on that source (eg, IP): the
			// public rate limit when we did not have a valid token with an applied limit, or the
			// token limit when the token could not be prepared for storage (eg, encrypt).
			appliedThrottleKey = fmt.Sprintf(
				"%s:%s:%s",
				redisThrottleKeyPrefix,
				rl.redis.keyPrefix,
				source,
			)
		case rl.strictRateLimit:
			// In the case where we could not identify a source of the request and the token
			// indicated an applied limit, we apply a shared rate limit for tokens, and in the case
			// of requests with no determined token limit, we apply a shared public rate limit.
			sharedKey := sharedPublicThrottleKey
			if apiTokenResult.limit {
				sharedKey = sharedTokenThrottleKey
			}
			logger.Debug().
				Msgf(
					"could not determine source of request, applying shared %s rate limit",
					sharedKey,
				)
			appliedThrottleKey = fmt.Sprintf(
				"%s:%s:%s",
				redisSharedThrottleKeyPrefix,
				rl.redis.keyPrefix,
				sharedKey,
			)
		default:
			// When not in strict rate limiting mode, we bypass the rate limiter for requests
			// where the source cannot be determined, including requests with a token limit when
			// the token could not be prepared for storage (eg, encrypt), as that limit is then
			// applied based on the source.
			logger.Warn().Msg("could not determine source of request, bypassing rate limiter")
			rl.next.ServeHTTP(w, r)
			return
		}
	}
	// Apply limit.
	tr, err := doThrottle(
		ctx,
		rl.redis.client,
		appliedThrottleKey,
		appliedRateLimit.burst,
		appliedRateLimit.rate,
		appliedRateLimit.period,
		appliedRateLimit.weight,
	)
	if err != nil {
		// Rate limiting fails open when Redis is unavailable.
		logger.Error().
			Err(redactError(err, appliedThrottleKey)).
			Msg("could not process throttling command")
		rl.next.ServeHTTP(w, r)
		return
	}
	rl.setRateLimitHeaders(w, tr)
	if tr.limit {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusTooManyRequests)
		message := rateLimitResponse{
			Message: "API rate limit exceeded",
		}
		if err := json.NewEncoder(w).Encode(message); err != nil {
			logger.Error().Err(err).Msg("could not serve 429")
		}
		return
	}
	rl.next.ServeHTTP(w, r)
}

func (rl *neonAPIRateLimiter) extractSource(r *http.Request, logger *zerolog.Logger) string {
	source, _, err := rl.sourceMatcher.Extract(r)
	if err != nil {
		logger.Debug().Err(err).Msg("could not extract source of request")
		return ""
	}
	return source
}

func (rl *neonAPIRateLimiter) processToken(
	ctx context.Context,
	r *http.Request,
	logger *zerolog.Logger,
) *apiTokenResult {
	// Default the result to utilize the default rate limiter for public consumption.
	result := &apiTokenResult{
		unlimited:    false,
		limit:        false,
		useSourceKey: false,
	}
	// Check for API token in header or query parameter.
	var token string
	if rl.tokenHeader != "" {
		token = r.Header.Get(rl.tokenHeader)
	}
	if token == "" && rl.tokenQueryParam != "" {
		token = r.URL.Query().Get(rl.tokenQueryParam)
	}
	if token == "" {
		return result
	}
	// Parsing first rejects malformed tokens without a round trip to Redis or the auth service.
	claims, err := rl.parseTokenClaims(token)
	if err != nil {
		logger.Debug().Err(redactError(err, token)).Msg("ignoring malformed token")
		return result
	}
	allowTokenStorage := true
	storedToken := token
	if rl.redis.storage.encrypt {
		encToken, err := rl.encryptString(token, rl.redis.keyPrefix)
		if err != nil {
			logger.Warn().Err(redactError(err, token)).Msg("error encrypting parsed token")
			allowTokenStorage = false
		} else {
			storedToken = encToken
		}
	}
	verifiedToken := false
	if !allowTokenStorage {
		// If we failed to encrypt the token value when set to encrypt, do not store the value and
		// perform verification only.
		verifiedToken = rl.fetchVerifyToken(ctx, token, logger)
	} else {
		// Check for cached key in Redis.
		tokenRedisKey := fmt.Sprintf(
			"%s:%s:%s",
			redisAPITokenKeyPrefix,
			rl.redis.keyPrefix,
			storedToken,
		)
		err = rl.redis.client.Get(ctx, tokenRedisKey).Err()
		if err != nil {
			// Key does not exist or an error with Redis, verify the token with the auth service.
			redisFailed := !errors.Is(err, redis.Nil)
			if redisFailed {
				logger.Warn().
					Err(redactError(err, tokenRedisKey)).
					Msg("error getting token from Redis")
			}
			verifiedToken = rl.fetchVerifyToken(ctx, token, logger)
			if verifiedToken && !redisFailed {
				rl.storeVerifiedToken(ctx, tokenRedisKey, claims, logger)
			}
		} else {
			// Found token stored in Redis, verified by the auth service.
			verifiedToken = true
		}
	}
	// If could not verify token or identify scopes, apply public limit.
	if !verifiedToken || claims.scopes == "" {
		result.unlimited = false
		result.limit = false
		return result
	}
	// Determine if token passthrough mode.
	if verifiedToken && !rl.applyTokenRateLimit {
		result.unlimited = true
		return result
	}
	switch rl.resolveScopeLevel(claims.scopes) {
	case scopeLevelUnlimited:
		result.unlimited = true
	case scopeLevelLimited:
		result.limit = true
		result.rateLimit = rl.tokenRateLimit
		if !allowTokenStorage {
			// Indicate that the token is valid, has a limit, but could not prepare the token for
			// storage based on configuration, so do not store but instead as a best effort apply
			// the token specific limit to the source (eg, IP).
			result.useSourceKey = true
		} else {
			// Set the throttle key if we are applying a limit and could successfully prepare the
			// token (eg, encrypt).
			result.throttleRedisKey = fmt.Sprintf(
				"%s:%s:%s",
				redisThrottleKeyPrefix,
				rl.redis.keyPrefix,
				storedToken,
			)
		}
	}
	return result
}

// resolveScopeLevel resolves the applicable scopes from highest to lowest precedence: service,
// unlimited, then limited, so that the order of the scopes in the token does not matter.
func (rl *neonAPIRateLimiter) resolveScopeLevel(scopes string) scopeLevel {
	tokenScopes := slices.DeleteFunc(strings.Fields(scopes), func(scope string) bool {
		return !matchesScopePrefixFilter(rl.scopes.PrefixFilter, scope)
	})
	if len(tokenScopes) == 0 {
		return scopeLevelNone
	}
	switch {
	case rl.scopes.ServiceScopeName != "" &&
		slices.Contains(tokenScopes, rl.scopes.ServiceScopeName):
		return scopeLevelUnlimited
	case rl.scopes.RateScopeUnlimitedName != "" &&
		slices.Contains(tokenScopes, rl.scopes.RateScopeUnlimitedName):
		return scopeLevelUnlimited
	case rl.scopes.RateScopeLimitedName != "" &&
		slices.Contains(tokenScopes, rl.scopes.RateScopeLimitedName):
		return scopeLevelLimited
	default:
		return scopeLevelNone
	}
}

// matchesScopePrefixFilter reports whether the scope is considered for rate limit handling, all the
// scopes being considered when the prefix filter is empty.
func matchesScopePrefixFilter(prefixFilter []string, scope string) bool {
	return len(prefixFilter) == 0 || slices.ContainsFunc(prefixFilter, func(prefix string) bool {
		return strings.HasPrefix(scope, prefix)
	})
}

func (rl *neonAPIRateLimiter) encryptString(value string, ad string) (string, error) {
	encValue, err := rl.redis.storage.encryptPrimitive.EncryptDeterministically(
		[]byte(value),
		[]byte(ad),
	)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(encValue), nil
}

func (rl *neonAPIRateLimiter) fetchVerifyToken(
	ctx context.Context,
	token string,
	logger *zerolog.Logger,
) bool {
	url := fmt.Sprintf("%s%s", rl.authService.ServiceUrl, rl.authService.TokenVerifyEndpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		logger.Error().Err(redactError(err, token)).Msg("error verifying token")
		return false
	}
	req.Header.Add("Accept", "application/json")
	req.Header.Add(rl.authService.TokenHeader, token)
	resp, err := rl.httpClient.Do(req)
	if err != nil {
		logger.Error().Err(redactError(err, token)).Msg("error verifying token")
		return false
	}
	// Drain and close the body to let the Transport reuse the connection.
	defer resp.Body.Close()
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		// Allow process to continue in case of response body drain issue.
		logger.Warn().Err(err).Msg("error draining token verification response body")
	}
	if resp.StatusCode != http.StatusOK {
		logger.Warn().Msg("could not verify parsed token ***")
		return false
	}
	return true
}

// parseTokenClaims decodes the token claims without verifying the signature, which is the
// responsibility of the auth service.
func (rl *neonAPIRateLimiter) parseTokenClaims(token string) (*tokenClaims, error) {
	decodedJwt, err := jwt.ParseSigned(token, tokenSignatureAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("error decoding token: %w", err)
	}
	var registeredClaims jwt.Claims
	var claims map[string]any
	if err := decodedJwt.UnsafeClaimsWithoutVerification(&registeredClaims, &claims); err != nil {
		return nil, fmt.Errorf("error decoding token claims: %w", err)
	}
	result := &tokenClaims{}
	if registeredClaims.Expiry != nil {
		result.expiry = registeredClaims.Expiry.Time()
	}
	switch scope := claims[rl.scopes.ClaimName].(type) {
	case string:
		result.scopes = scope
	case []any:
		scopes := make([]string, 0, len(scope))
		for _, s := range scope {
			if str, ok := s.(string); ok {
				scopes = append(scopes, str)
			}
		}
		result.scopes = strings.Join(scopes, " ")
	}
	return result, nil
}

func (rl *neonAPIRateLimiter) storeVerifiedToken(
	ctx context.Context,
	key string,
	claims *tokenClaims,
	logger *zerolog.Logger,
) {
	ttl := maxTokenCacheTTL
	if !claims.expiry.IsZero() {
		ttl = min(ttl, time.Until(claims.expiry))
	}
	if ttl <= 0 {
		return
	}
	if err := rl.redis.client.Set(ctx, key, redisVerifiedTokenValue, ttl).Err(); err != nil {
		logger.Warn().Err(redactError(err, key)).Msg("error persisting verified token to Redis")
	}
}

func throttleCmd(
	ctx context.Context,
	rdb neonRateLimiterRedisInterface,
	key string,
	burst int64,
	rate int64,
	period int64,
	weight int64,
) (*redis.StringSliceCmd, error) {
	cmd := redis.NewStringSliceCmd(ctx, redisClThrottleCmd, key, burst, rate, period, weight)
	if err := rdb.Process(ctx, cmd); err != nil {
		return cmd, err
	}
	return cmd, nil
}

func doThrottle(
	ctx context.Context,
	rdb neonRateLimiterRedisInterface,
	key string,
	burst int64,
	rate int64,
	period int64,
	weight int64,
) (*throttleResult, error) {
	cmd, err := throttleCmd(ctx, rdb, key, burst, rate, period, weight)
	if err != nil {
		return nil, err
	}
	r, err := cmd.Result()
	if err != nil {
		return nil, err
	}
	if len(r) != 5 {
		return nil, fmt.Errorf("unexpected %s reply length: %d", redisClThrottleCmd, len(r))
	}

	tr := throttleResult{}
	if v, err := strconv.Atoi(r[0]); v == 0 && err == nil {
		tr.limit = false
	} else {
		tr.limit = true
	}
	if v, err := strconv.Atoi(r[1]); v >= 0 && err == nil {
		// The CL.THROTTLE command comes back with totalLimit + 1
		tr.totalLimit = int64(v) - 1
		if tr.totalLimit < 0 {
			tr.totalLimit = 0
		}
	}
	if v, err := strconv.Atoi(r[2]); v >= 0 && err == nil {
		tr.remaining = int64(v)
	}
	if v, err := strconv.Atoi(r[3]); v >= 0 && err == nil {
		tr.retryAfter = int64(v)
	}
	if v, err := strconv.Atoi(r[4]); v >= 0 && err == nil {
		tr.reset = int64(v)
	}

	return &tr, nil
}

func (rl *neonAPIRateLimiter) setRateLimitHeaders(
	w http.ResponseWriter,
	result *throttleResult,
) {
	if v := result.totalLimit; v >= 0 {
		w.Header().Add("X-RateLimit-Limit", strconv.Itoa(int(v)))
	}
	if v := result.remaining; v >= 0 {
		w.Header().Add("X-RateLimit-Remaining", strconv.Itoa(int(v)))
	}
	if v := result.reset; v > 0 {
		w.Header().Add("X-RateLimit-Reset", strconv.Itoa(int(v)))
	}
	if result.limit {
		if v := result.retryAfter; v >= 0 {
			if v == 0 {
				w.Header().Add("Retry-After", "1")
			} else {
				w.Header().Add("Retry-After", strconv.Itoa(int(v)))
			}
		}
	}
}
