package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ----- Defaults -----

func TestDefaultRAConfig_Shape(t *testing.T) {
	c := defaultRAConfig()
	if c.Server.Port != 18080 {
		t.Errorf("default RA port: got %d, want 18080", c.Server.Port)
	}
	if c.Auth.Type != "static" {
		t.Errorf("default auth type: got %q", c.Auth.Type)
	}
	if c.CA.Type != "self" {
		t.Errorf("default CA type: got %q", c.CA.Type)
	}
	if c.DNS.Type != "noop" {
		t.Errorf("default DNS type: got %q", c.DNS.Type)
	}
	if c.TLClient.BaseURL == "" {
		t.Error("default tl-client base-url must be non-empty")
	}
}

func TestDefaultTLConfig_Shape(t *testing.T) {
	c := defaultTLConfig()
	if c.Server.Port != 18081 {
		t.Errorf("default TL port: got %d, want 18081", c.Server.Port)
	}
	if c.Merkle.Origin == "" {
		t.Error("default TL merkle origin must be non-empty")
	}
	if c.Merkle.TileStorage.Type != "filesystem" {
		t.Errorf("default tile-storage type: got %q", c.Merkle.TileStorage.Type)
	}
	if !c.Auth.PublicRead {
		t.Error("TL default should allow public reads")
	}
}

// ----- LoadRA -----

func TestLoadRA_MissingFile(t *testing.T) {
	_, err := LoadRA("/nonexistent/does-not-exist.yaml")
	if err == nil {
		t.Fatal("expected error on missing file")
	}
}

func TestLoadRA_ValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ra.yaml")
	yaml := `
server:
  host: "127.0.0.1"
  port: 9090
auth:
  type: static
  static:
    api-key: "dev-key"
ca:
  type: self
  self:
    org: "Test CA"
    validity-days: 30
    data-dir: "` + dir + `/ca"
dns:
  type: noop
keys:
  type: file
  file:
    path: "` + dir + `/keys"
store:
  type: sqlite
  sqlite:
    path: "` + dir + `/db"
tl-client:
  base-url: "http://localhost:18081"
log:
  level: info
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadRA(path)
	if err != nil {
		t.Fatalf("LoadRA: %v", err)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("port: got %d want 9090", cfg.Server.Port)
	}
	if cfg.Auth.Static.APIKey != "dev-key" {
		t.Errorf("api key not loaded: got %q", cfg.Auth.Static.APIKey)
	}
	// Default applied: TLClient.Timeout is non-zero.
	if cfg.TLClient.Timeout <= 0 {
		t.Error("tl-client timeout default not applied")
	}
}

func TestLoadRA_EnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ra.yaml")
	// File says port 9090; env override pushes to 19000.
	os.WriteFile(path, []byte(`
server: {host: "127.0.0.1", port: 9090}
auth: {type: static, static: {api-key: "x"}}
ca: {type: self, self: {org: "t", validity-days: 1, data-dir: "`+dir+`"}}
dns: {type: noop}
keys: {type: file, file: {path: "`+dir+`"}}
store: {type: sqlite, sqlite: {path: "`+dir+`/db"}}
tl-client: {base-url: "http://x"}
`), 0o600)

	t.Setenv("ANS_RA_SERVER__PORT", "19000")
	cfg, err := LoadRA(path)
	if err != nil {
		t.Fatalf("LoadRA: %v", err)
	}
	if cfg.Server.Port != 19000 {
		t.Errorf("env override ignored: got port %d, want 19000", cfg.Server.Port)
	}
}

func TestLoadRA_ValidationFailure(t *testing.T) {
	// Missing tl-client.base-url → Validate fails after unmarshal.
	dir := t.TempDir()
	path := filepath.Join(dir, "ra.yaml")
	os.WriteFile(path, []byte(`
server: {port: 9090}
auth: {type: static, static: {api-key: "x"}}
ca: {type: self, self: {org: "o", validity-days: 1, data-dir: "`+dir+`"}}
dns: {type: noop}
keys: {type: file, file: {path: "`+dir+`"}}
store: {type: sqlite, sqlite: {path: "`+dir+`/db"}}
tl-client: {base-url: ""}
`), 0o600)

	_, err := LoadRA(path)
	if err == nil {
		t.Fatal("expected Validate failure")
	}
	if !strings.Contains(err.Error(), "tl-client.base-url") {
		t.Errorf("expected tl-client.base-url error, got %v", err)
	}
}

// ----- VLEI validation -----

func TestRAConfig_ValidateVLEI(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*RAConfig)
		wantErr string // substring; "" means must pass
	}{
		{"noop default", func(*RAConfig) {}, ""},
		{"verifier with valid url", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "verifier", BaseURL: "http://vlei-verifier:7676"}
		}, ""},
		{"verifier https", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "verifier", BaseURL: "https://vlei.internal"}
		}, ""},
		{"verifier missing base-url", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "verifier"}
		}, "vlei.base-url is required"},
		{"verifier non-http scheme", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "verifier", BaseURL: "ftp://host"}
		}, "valid http(s) URL"},
		{"verifier no host", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "verifier", BaseURL: "http:///path"}
		}, "valid http(s) URL"},
		{"unsupported type", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "bogus"}
		}, "vlei.type"},
		{"negative present-timeout", func(c *RAConfig) {
			c.VLEI = VLEI{Type: "noop", PresentTimeout: -time.Second}
		}, "vlei.present-timeout must not be negative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultRAConfig()
			cfg.Auth.Static.APIKey = "test-key" // satisfy the auth check ahead of vlei
			tc.mutate(cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected pass, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// ----- ENS validation -----

func TestRAConfig_ValidateENS(t *testing.T) {
	const rpc = "https://ethereum-sepolia-rpc.publicnode.com"
	cases := []struct {
		name    string
		mutate  func(*RAConfig)
		wantErr string // substring; "" means must pass
	}{
		{"empty type disables the kind", func(*RAConfig) {}, ""},
		{"off", func(c *RAConfig) { c.ENS = ENS{Type: "off"} }, ""},
		{"noop with chain id", func(c *RAConfig) {
			c.ENS = ENS{Type: "noop", ChainID: 11155111}
		}, ""},
		{"noop missing chain id", func(c *RAConfig) {
			c.ENS = ENS{Type: "noop"}
		}, "ens.chain-id is required"},
		{"rpc on sepolia (default helper)", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc, ChainID: 11155111}
		}, ""},
		{"rpc on mainnet (default helper)", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc, ChainID: 1}
		}, ""},
		{"rpc with explicit helper on another chain", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc, ChainID: 17000, UniversalHelper: "0x" + strings.Repeat("ab", 20)}
		}, ""},
		{"rpc on a chain without a default helper", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc, ChainID: 17000}
		}, "ens.universal-helper is required for ens.chain-id 17000"},
		{"rpc missing chain id", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc}
		}, "ens.chain-id is required"},
		{"rpc missing url", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", ChainID: 1}
		}, "ens.rpc-url"},
		{"rpc non-http url", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "ftp://node", ChainID: 1}
		}, "ens.rpc-url"},
		{"rpc url with an api-key query string", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "https://rpc.example/v1?apikey=secret", ChainID: 1}
		}, ""},
		{"rpc url with userinfo", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "https://user:pw@rpc.example", ChainID: 1}
		}, "ens.rpc-url: userinfo not allowed"},
		{"rpc url with fragment", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "https://rpc.example/#x", ChainID: 1}
		}, "ens.rpc-url: fragment not allowed"},
		{"rpc url without host", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "https:///path", ChainID: 1}
		}, "ens.rpc-url: missing host"},
		{"rpc url unparseable", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: "http://\x00bad", ChainID: 1}
		}, "ens.rpc-url is invalid"},
		{"rpc bad helper", func(c *RAConfig) {
			c.ENS = ENS{Type: "rpc", RPCURL: rpc, ChainID: 1, UniversalHelper: "0x1234"}
		}, "ens.universal-helper must be a 0x-prefixed 20-byte address"},
		{"unsupported type", func(c *RAConfig) {
			c.ENS = ENS{Type: "bogus"}
		}, "ens.type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultRAConfig()
			cfg.Auth.Static.APIKey = "test-key"
			tc.mutate(cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected pass, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestIsHexAddress(t *testing.T) {
	mainnetHelper, _ := DefaultENSUniversalHelper(1)
	valid := []string{mainnetHelper, "0x" + strings.Repeat("0", 40), "0x" + strings.Repeat("F", 40)}
	for _, s := range valid {
		if !isHexAddress(s) {
			t.Errorf("isHexAddress(%q) = false, want true", s)
		}
	}
	invalid := []string{"", "0x1234", strings.Repeat("a", 42), "0x" + strings.Repeat("z", 40), "0X" + strings.Repeat("0", 40)}
	for _, s := range invalid {
		if isHexAddress(s) {
			t.Errorf("isHexAddress(%q) = true, want false", s)
		}
	}
}

func TestENSEffectiveUniversalHelper(t *testing.T) {
	for _, tc := range []struct {
		name string
		ens  ENS
		want string
	}{
		{"mainnet default", ENS{ChainID: 1}, "0x46ae127d14683ac74ef151e46ae2117a1a25c676"},
		{"sepolia default", ENS{ChainID: 11155111}, "0xd453e5bdb62cc3bea84341b1e306319c8ffd7dfe"},
		{"explicit overrides default", ENS{ChainID: 1, UniversalHelper: "0x" + strings.Repeat("1", 40)}, "0x" + strings.Repeat("1", 40)},
		{"no default for chain", ENS{ChainID: 17000}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ens.EffectiveUniversalHelper(); got != tc.want {
				t.Fatalf("EffectiveUniversalHelper = %q, want %q", got, tc.want)
			}
		})
	}
}

// ----- LoadTL -----

func TestLoadTL_MissingFile(t *testing.T) {
	_, err := LoadTL("/nonexistent.yaml")
	if err == nil {
		t.Fatal("expected error on missing file")
	}
}

func TestLoadTL_ValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tl.yaml")
	os.WriteFile(path, []byte(`
server: {host: "127.0.0.1", port: 18081}
auth: {type: static, static: {api-key: "tl-key"}, public-read: true}
keys: {type: file, file: {path: "`+dir+`/keys"}}
store: {type: sqlite, sqlite: {path: "`+dir+`/db"}}
merkle:
  origin: "ans-demo"
  tile-storage:
    type: filesystem
    filesystem:
      path: "`+dir+`/tiles"
  checkpoint-interval: 3s
log:
  level: debug
`), 0o600)
	cfg, err := LoadTL(path)
	if err != nil {
		t.Fatalf("LoadTL: %v", err)
	}
	if cfg.Merkle.Origin != "ans-demo" {
		t.Errorf("origin: got %q want ans-demo", cfg.Merkle.Origin)
	}
	if cfg.Merkle.CheckpointInterval != 3*time.Second {
		t.Errorf("checkpoint interval: got %v want 3s", cfg.Merkle.CheckpointInterval)
	}
}

// TestRAConfig_Validate_ACMEServerIssuer pins the valid-acme arm:
// a complete acme block passes validation.
func TestRAConfig_Validate_ACMEServerIssuer(t *testing.T) {
	dir := t.TempDir()
	c := defaultRAConfig()
	c.Auth.Static = &AuthStatic{APIKey: "x"}
	c.CA.Self.DataDir = dir
	c.Keys.File.Path = dir
	c.Store.SQLite.Path = filepath.Join(dir, "db")
	c.CA.Server = &CAServer{Type: "acme", ACME: &CAServerACME{
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		Email:        "ops@example.com",
		DataDir:      dir,
	}}
	c.DNS.Type = "lookup" // acme requires the real verifier
	if err := c.Validate(); err != nil {
		t.Fatalf("valid acme config rejected: %v", err)
	}
	if !c.CA.Server.IsACME() {
		t.Error("IsACME must report true for type acme")
	}
	if (&CAServer{}).IsACME() {
		t.Error("IsACME must report false for the self default")
	}
}

// TestRAConfig_Validate_CASelfAWSKMS pins the valid arm of the
// ca.self.aws-kms block: a full key ARN in the configured region
// passes validation.
func TestRAConfig_Validate_CASelfAWSKMS(t *testing.T) {
	dir := t.TempDir()
	c := defaultRAConfig()
	c.Auth.Static = &AuthStatic{APIKey: "x"}
	c.CA.Self.DataDir = dir
	c.Keys.File.Path = dir
	c.Store.SQLite.Path = filepath.Join(dir, "db")
	c.CA.Self.AWSKMS = &CASelfAWSKMS{
		Region:  "us-east-1",
		KeyARN:  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		Timeout: 5 * time.Second,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid ca.self.aws-kms config rejected: %v", err)
	}
}

// ----- RAConfig.Validate error branches -----

func TestRAConfig_Validate_Errors(t *testing.T) {
	dir := t.TempDir()
	good := func() *RAConfig {
		// Start from defaults, fill in a valid path.
		c := defaultRAConfig()
		c.Auth.Static = &AuthStatic{APIKey: "x"}
		c.CA.Self.DataDir = dir
		c.Keys.File.Path = dir
		c.Store.SQLite.Path = filepath.Join(dir, "db")
		return c
	}
	tests := []struct {
		name   string
		mutate func(c *RAConfig)
		want   string
	}{
		{"port out of range: 0", func(c *RAConfig) { c.Server.Port = 0 }, "server.port"},
		{"port out of range: huge", func(c *RAConfig) { c.Server.Port = 70000 }, "server.port"},
		{"unsupported ca.type", func(c *RAConfig) { c.CA.Type = "vault" }, "ca.type"},
		{"missing ca.self.data-dir", func(c *RAConfig) { c.CA.Self.DataDir = "" }, "ca.self.data-dir"},
		{"invalid ca.self.validity-days", func(c *RAConfig) { c.CA.Self.ValidityDays = 0 }, "validity-days"},
		{"server CA missing data-dir", func(c *RAConfig) {
			c.CA.Server = &CAServer{ValidityDays: 7}
		}, "ca.server.data-dir"},
		{"server CA bad validity", func(c *RAConfig) {
			c.CA.Server = &CAServer{DataDir: dir, ValidityDays: 0}
		}, "ca.server.validity-days"},
		{"acme missing block", func(c *RAConfig) {
			c.CA.Server = &CAServer{Type: "acme"}
		}, "ca.server.acme block"},
		{"acme missing directory-url", func(c *RAConfig) {
			c.CA.Server = &CAServer{Type: "acme", ACME: &CAServerACME{DataDir: dir}}
		}, "directory-url"},
		{"acme missing data-dir", func(c *RAConfig) {
			c.CA.Server = &CAServer{Type: "acme", ACME: &CAServerACME{DirectoryURL: "https://acme.example/dir"}}
		}, "acme.data-dir"},
		{"unsupported server issuer type", func(c *RAConfig) {
			c.CA.Server = &CAServer{Type: "vault"}
		}, "ca.server.type"},
		{"acme issuer with noop dns", func(c *RAConfig) {
			c.CA.Server = &CAServer{Type: "acme", ACME: &CAServerACME{
				DirectoryURL: "https://acme.example/dir", DataDir: dir,
			}}
			c.DNS.Type = "noop"
		}, "requires dns.type 'lookup'"},
		{"unsupported dns.type", func(c *RAConfig) { c.DNS.Type = "bind" }, "dns.type"},
		{"unsupported keys.type", func(c *RAConfig) { c.Keys.Type = "vault" }, "keys.type"},
		{"missing keys.file.path", func(c *RAConfig) { c.Keys.File.Path = "" }, "keys.file.path"},
		{"aws-kms missing block", func(c *RAConfig) { c.Keys = Keys{Type: "aws-kms"} }, "keys.aws-kms.keys"},
		{"aws-kms empty key map", func(c *RAConfig) {
			c.Keys = Keys{Type: "aws-kms", AWSKMS: &KeysAWSKMS{Keys: map[string]string{}}}
		}, "keys.aws-kms.keys"},
		{"aws-kms empty key reference", func(c *RAConfig) {
			c.Keys = Keys{Type: "aws-kms", AWSKMS: &KeysAWSKMS{Keys: map[string]string{"ans-ra-signer": ""}}}
		}, "empty entry"},
		{"aws-kms negative timeout", func(c *RAConfig) {
			c.Keys = Keys{Type: "aws-kms", AWSKMS: &KeysAWSKMS{Keys: map[string]string{"ans-ra-signer": "alias/ra"}, Timeout: -time.Second}}
		}, "keys.aws-kms.timeout must not be negative"},
		{"ca.self aws-kms missing region", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{KeyARN: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"}
		}, "ca.self.aws-kms.region"},
		{"ca.self aws-kms missing key-arn", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{Region: "us-east-1"}
		}, "ca.self.aws-kms.key-arn"},
		{"ca.self aws-kms alias arn", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{Region: "us-east-1", KeyARN: "arn:aws:kms:us-east-1:111122223333:alias/root"}
		}, "aliases are not accepted"},
		{"ca.self aws-kms bare alias", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{Region: "us-east-1", KeyARN: "alias/root"}
		}, "ca.self.aws-kms.key-arn"},
		{"ca.self aws-kms region mismatch", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{Region: "eu-west-1", KeyARN: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"}
		}, "not ca.self.aws-kms.region"},
		{"ca.self aws-kms negative timeout", func(c *RAConfig) {
			c.CA.Self.AWSKMS = &CASelfAWSKMS{Region: "us-east-1", KeyARN: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", Timeout: -time.Second}
		}, "ca.self.aws-kms.timeout must not be negative"},
		{"unsupported store.type", func(c *RAConfig) { c.Store.Type = "postgres" }, "store.type"},
		{"missing store.sqlite.path", func(c *RAConfig) { c.Store.SQLite.Path = "" }, "store.sqlite.path"},
		{"missing tl-client.base-url", func(c *RAConfig) { c.TLClient.BaseURL = "" }, "tl-client.base-url"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := good()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error mentioning %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q missing %q", err, tc.want)
			}
		})
	}
}

func TestRAConfig_Validate_AppliesDefaultTLClientTimeout(t *testing.T) {
	dir := t.TempDir()
	c := defaultRAConfig()
	c.Auth.Static = &AuthStatic{APIKey: "x"}
	c.CA.Self.DataDir = dir
	c.Keys.File.Path = dir
	c.Store.SQLite.Path = filepath.Join(dir, "db")
	c.TLClient.Timeout = 0 // intentionally unset

	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.TLClient.Timeout != 10*time.Second {
		t.Errorf("timeout default not applied: got %v", c.TLClient.Timeout)
	}
}

func TestDefaultRAConfig_EventsFeedRetention(t *testing.T) {
	c := defaultRAConfig()
	if c.EventsFeed.Retention != 720*time.Hour {
		t.Errorf("default events-feed retention: got %v, want 720h", c.EventsFeed.Retention)
	}
}

func TestRAConfig_Validate_ClampsNonPositiveRetention(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		set  time.Duration
	}{
		{"zero", 0},
		{"negative", -time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := defaultRAConfig()
			c.Auth.Static = &AuthStatic{APIKey: "x"}
			c.CA.Self.DataDir = dir
			c.Keys.File.Path = dir
			c.Store.SQLite.Path = filepath.Join(dir, "db")
			c.EventsFeed.Retention = tc.set

			if err := c.Validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			if c.EventsFeed.Retention != 720*time.Hour {
				t.Errorf("retention clamp not applied: got %v, want 720h", c.EventsFeed.Retention)
			}
		})
	}
}

// ----- TLConfig.Validate error branches -----

func TestTLConfig_Validate_Errors(t *testing.T) {
	dir := t.TempDir()
	good := func() *TLConfig {
		c := defaultTLConfig()
		c.Auth.Static = &AuthStatic{APIKey: "x"}
		c.Keys.File.Path = dir
		c.Store.SQLite.Path = filepath.Join(dir, "db")
		c.Merkle.TileStorage.Filesystem.Path = filepath.Join(dir, "tiles")
		return c
	}
	tests := []struct {
		name   string
		mutate func(c *TLConfig)
		want   string
	}{
		{"bad port", func(c *TLConfig) { c.Server.Port = -1 }, "server.port"},
		{"missing merkle.origin", func(c *TLConfig) { c.Merkle.Origin = "" }, "merkle.origin"},
		{"bad tile-storage.type", func(c *TLConfig) { c.Merkle.TileStorage.Type = "s3" }, "tile-storage.type"},
		{"missing tile-storage path", func(c *TLConfig) {
			c.Merkle.TileStorage.Filesystem = nil
		}, "tile-storage.filesystem.path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := good()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error mentioning %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q missing %q", err, tc.want)
			}
		})
	}
}

func TestTLConfig_Validate_AppliesDefaultCheckpointInterval(t *testing.T) {
	dir := t.TempDir()
	c := defaultTLConfig()
	c.Auth.Static = &AuthStatic{APIKey: "x"}
	c.Keys.File.Path = dir
	c.Store.SQLite.Path = filepath.Join(dir, "db")
	c.Merkle.TileStorage.Filesystem.Path = filepath.Join(dir, "tiles")
	c.Merkle.CheckpointInterval = 0

	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.Merkle.CheckpointInterval != 10*time.Second {
		t.Errorf("checkpoint-interval default not applied: got %v", c.Merkle.CheckpointInterval)
	}
}

// ----- validateAuth -----

func TestValidateAuth(t *testing.T) {
	t.Run("static ok", func(t *testing.T) {
		if err := validateAuth(&Auth{Type: "static", Static: &AuthStatic{APIKey: "x"}}); err != nil {
			t.Errorf("got %v", err)
		}
	})
	t.Run("static missing key", func(t *testing.T) {
		err := validateAuth(&Auth{Type: "static", Static: &AuthStatic{}})
		if err == nil || !strings.Contains(err.Error(), "api-key") {
			t.Errorf("expected api-key error, got %v", err)
		}
	})
	t.Run("static nil sub-config", func(t *testing.T) {
		err := validateAuth(&Auth{Type: "static"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("oidc ok", func(t *testing.T) {
		if err := validateAuth(&Auth{Type: "oidc", OIDC: &AuthOIDC{IssuerURL: "http://x", Audience: "a"}}); err != nil {
			t.Errorf("got %v", err)
		}
	})
	t.Run("oidc missing audience", func(t *testing.T) {
		err := validateAuth(&Auth{Type: "oidc", OIDC: &AuthOIDC{IssuerURL: "http://x"}})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("oidc nil sub-config", func(t *testing.T) {
		err := validateAuth(&Auth{Type: "oidc"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("unknown type", func(t *testing.T) {
		err := validateAuth(&Auth{Type: "kerberos"})
		if err == nil || !strings.Contains(err.Error(), "auth.type") {
			t.Errorf("expected auth.type error, got %v", err)
		}
	})
}

// ----- validateKeys -----

func TestValidateKeys(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		if err := validateKeys(&Keys{Type: "file", File: &KeysFile{Path: "/tmp"}}); err != nil {
			t.Errorf("got %v", err)
		}
	})
	t.Run("wrong type", func(t *testing.T) {
		err := validateKeys(&Keys{Type: "kms"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("nil file", func(t *testing.T) {
		err := validateKeys(&Keys{Type: "file"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("empty path", func(t *testing.T) {
		err := validateKeys(&Keys{Type: "file", File: &KeysFile{}})
		if err == nil {
			t.Error("expected error")
		}
	})
}

// ----- validateStore -----

func TestValidateStore(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		if err := validateStore(&Store{Type: "sqlite", SQLite: &StoreSQLite{Path: "/tmp/db"}}); err != nil {
			t.Errorf("got %v", err)
		}
	})
	t.Run("wrong type", func(t *testing.T) {
		err := validateStore(&Store{Type: "mysql"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("nil sqlite", func(t *testing.T) {
		err := validateStore(&Store{Type: "sqlite"})
		if err == nil {
			t.Error("expected error")
		}
	})
	t.Run("empty path", func(t *testing.T) {
		err := validateStore(&Store{Type: "sqlite", SQLite: &StoreSQLite{}})
		if err == nil {
			t.Error("expected error")
		}
	})
}

func TestLoadTL_AWSKMSKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tl.yaml")
	if err := os.WriteFile(path, []byte(`
server: {host: "127.0.0.1", port: 18081}
auth: {type: static, static: {api-key: "tl-key"}, public-read: true}
keys:
  type: aws-kms
  aws-kms:
    region: us-east-1
    timeout: 3s
    keys:
      ans-tl-attestation: "arn:aws:kms:us-east-1:111122223333:alias/ans-tl"
store: {type: sqlite, sqlite: {path: "`+dir+`/db"}}
merkle:
  origin: "ans-demo"
  tile-storage:
    type: filesystem
    filesystem:
      path: "`+dir+`/tiles"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadTL(path)
	if err != nil {
		t.Fatalf("LoadTL: %v", err)
	}
	if cfg.Keys.Type != "aws-kms" || cfg.Keys.AWSKMS == nil {
		t.Fatalf("keys = %+v, want an aws-kms block", cfg.Keys)
	}
	if cfg.Keys.AWSKMS.Region != "us-east-1" {
		t.Errorf("region: got %q", cfg.Keys.AWSKMS.Region)
	}
	if got := cfg.Keys.AWSKMS.Keys["ans-tl-attestation"]; got != "arn:aws:kms:us-east-1:111122223333:alias/ans-tl" {
		t.Errorf("key map: got %q", got)
	}
	if cfg.Keys.AWSKMS.Timeout != 3*time.Second {
		t.Errorf("timeout: got %v, want 3s", cfg.Keys.AWSKMS.Timeout)
	}
}

// ----- statusToken reuse -----

func TestValidateStatusTokenReuse(t *testing.T) {
	st := StatusTokenCfg{}
	if err := validateStatusTokenReuse(&st); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	if st.ReuseWindow != 30*time.Minute || st.CacheEntries != 10000 {
		t.Errorf("defaults not applied: %+v", st)
	}
	st = StatusTokenCfg{ReuseWindow: 10 * time.Minute, CacheEntries: 5}
	if err := validateStatusTokenReuse(&st); err != nil || st.ReuseWindow != 10*time.Minute || st.CacheEntries != 5 {
		t.Errorf("explicit values must be kept: %v %+v", err, st)
	}
	for name, bad := range map[string]StatusTokenCfg{
		"negative ttl":          {TTL: -1},
		"negative reuseWindow":  {ReuseWindow: -time.Second},
		"negative cacheEntries": {CacheEntries: -1},
	} {
		if err := validateStatusTokenReuse(&bad); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}
