package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func yamlNode(s string) *yaml.Node {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(s), &n); err != nil {
		panic(err)
	}
	return n.Content[0]
}

func TestDefaults(t *testing.T) {
	if err := os.Unsetenv("CLAVIS_CONFIG"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":8080" {
		t.Fatalf("addr = %q", cfg.Server.Addr)
	}
	if cfg.Agent.Token.DefaultTTL.Duration() != 24*time.Hour ||
		cfg.Agent.Token.MaxTTL.Duration() != 90*24*time.Hour {
		t.Fatalf("agent token defaults: %+v", cfg.Agent.Token)
	}
	if cfg.Server.BaseURL != "http://localhost:8080" {
		t.Fatalf("base url = %q", cfg.Server.BaseURL)
	}
	if cfg.Database.Path != filepath.Join("data", "clavis.db") {
		t.Fatalf("db path = %q", cfg.Database.Path)
	}
	if cfg.Keys.RootKeyFile != filepath.Join("data", "root.key") {
		t.Fatalf("key file = %q", cfg.Keys.RootKeyFile)
	}
}

func TestLoadYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clavis.yaml")
	content := `
server:
  addr: "127.0.0.1:9999"
  base_url: "https://clavis.example.com/"
  read_timeout: 3s
  write_timeout: 4
  max_body_bytes: 2048
database:
  path: /tmp/custom.db
keys:
  provider: env
  root_key_env: MY_KEY
log:
  level: debug
  format: console
agent:
  token:
    default_ttl: 48h
    max_ttl: 2880h
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != "127.0.0.1:9999" || cfg.Server.BaseURL != "https://clavis.example.com" {
		t.Fatalf("server: %+v", cfg.Server)
	}
	if cfg.Server.ReadTimeout.Duration().Seconds() != 3 || cfg.Server.WriteTimeout.Duration().Seconds() != 4 {
		t.Fatalf("durations: %v %v", cfg.Server.ReadTimeout, cfg.Server.WriteTimeout)
	}
	if cfg.Database.Path != "/tmp/custom.db" || cfg.Keys.Provider != "env" || cfg.Keys.RootKeyEnv != "MY_KEY" {
		t.Fatalf("config: %+v", cfg)
	}
	if cfg.Log.Level != "debug" || cfg.Log.Format != "console" {
		t.Fatalf("log: %+v", cfg.Log)
	}
	if cfg.Agent.Token.DefaultTTL.Duration() != 48*time.Hour ||
		cfg.Agent.Token.MaxTTL.Duration() != 2880*time.Hour {
		t.Fatalf("agent token config: %+v", cfg.Agent.Token)
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("CLAVIS_SERVER_ADDR", ":9000")
	t.Setenv("CLAVIS_SERVER_BASE_URL", "https://env.example.com")
	t.Setenv("CLAVIS_DB_PATH", "/tmp/env.db")
	t.Setenv("CLAVIS_KEY_PROVIDER", "env")
	t.Setenv("CLAVIS_ROOT_KEY_ENV", "ROOT_KEY")
	t.Setenv("CLAVIS_LOG_LEVEL", "warn")
	t.Setenv("CLAVIS_LOG_FORMAT", "json")
	t.Setenv("CLAVIS_DEV", "true")
	t.Setenv("CLAVIS_MAX_BODY_BYTES", "4096")
	t.Setenv("CLAVIS_READ_TIMEOUT", "7s")
	t.Setenv("CLAVIS_AGENT_TOKEN_DEFAULT_TTL", "48h")
	t.Setenv("CLAVIS_AGENT_TOKEN_MAX_TTL", "4320h")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":9000" || cfg.Server.BaseURL != "https://env.example.com" {
		t.Fatalf("server: %+v", cfg.Server)
	}
	if cfg.Database.Path != "/tmp/env.db" || cfg.Keys.Provider != "env" || cfg.Keys.RootKeyEnv != "ROOT_KEY" {
		t.Fatalf("config: %+v", cfg)
	}
	if cfg.Log.Level != "warn" || cfg.Log.Format != "json" || !cfg.Server.Dev {
		t.Fatalf("misc: %+v %+v", cfg.Log, cfg.Server)
	}
	if cfg.Server.MaxBodyBytes != 4096 || cfg.Server.ReadTimeout.Duration().Seconds() != 7 {
		t.Fatalf("numeric: %+v", cfg.Server)
	}
	if cfg.Agent.Token.DefaultTTL.Duration() != 48*time.Hour ||
		cfg.Agent.Token.MaxTTL.Duration() != 4320*time.Hour {
		t.Fatalf("agent token env: %+v", cfg.Agent.Token)
	}
}

func TestDataDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIS_DATA_DIR", dir)
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Path != filepath.Join(dir, "clavis.db") || cfg.Keys.RootKeyFile != filepath.Join(dir, "root.key") {
		t.Fatalf("derived paths: %q %q", cfg.Database.Path, cfg.Keys.RootKeyFile)
	}
}

func TestConfigPathFromEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("log:\n  level: error\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAVIS_CONFIG", path)
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Log.Level != "error" {
		t.Fatalf("level = %q", cfg.Log.Level)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing config accepted")
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("server:\n  read_timeout: not-a-duration\n"), 0o600)
	if _, err := Load(bad); err == nil {
		t.Fatal("bad duration accepted")
	}

	badInt := filepath.Join(t.TempDir(), "badint.yaml")
	_ = os.WriteFile(badInt, []byte("server:\n  read_timeout: {}\n"), 0o600)
	if _, err := Load(badInt); err == nil {
		t.Fatal("bad duration type accepted")
	}

	unknown := filepath.Join(t.TempDir(), "unknown.yaml")
	_ = os.WriteFile(unknown, []byte("server:\n  read_timout: 3s\n"), 0o600)
	if _, err := Load(unknown); err == nil {
		t.Fatal("unknown config key accepted")
	}
}

func TestEnvErrors(t *testing.T) {
	cases := map[string]string{
		"CLAVIS_DEV":              "maybe",
		"CLAVIS_METRICS_PUBLIC":   "nope",
		"CLAVIS_READ_TIMEOUT":     "soon",
		"CLAVIS_WRITE_TIMEOUT":    "soon",
		"CLAVIS_IDLE_TIMEOUT":     "soon",
		"CLAVIS_SHUTDOWN_TIMEOUT": "soon",
		"CLAVIS_MAX_BODY_BYTES":   "lots",
	}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := Load(""); err == nil {
				t.Fatal("invalid env accepted")
			}
		})
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]func(*Config){
		"bad outbound":      func(c *Config) { c.Security.OutboundAllowlist = []string{"not-an-ip"} },
		"empty addr":        func(c *Config) { c.Server.Addr = "" },
		"small body":        func(c *Config) { c.Server.MaxBodyBytes = 1 },
		"huge body":         func(c *Config) { c.Server.MaxBodyBytes = 1 << 31 },
		"zero read":         func(c *Config) { c.Server.ReadTimeout = 0 },
		"zero write":        func(c *Config) { c.Server.WriteTimeout = 0 },
		"zero idle":         func(c *Config) { c.Server.IdleTimeout = 0 },
		"zero shutdown":     func(c *Config) { c.Server.ShutdownTimeout = 0 },
		"relative base url": func(c *Config) { c.Server.BaseURL = "/relative" },
		"bad scheme":        func(c *Config) { c.Server.BaseURL = "ftp://example.com" },
		"unknown db":        func(c *Config) { c.Database.Driver = "mysql" },
		"postgres":          func(c *Config) { c.Database.Driver = "postgres" },
		"empty db path":     func(c *Config) { c.Database.Path = "" },
		"unknown provider":  func(c *Config) { c.Keys.Provider = "kms" },
		"empty key file":    func(c *Config) { c.Keys.Provider = "file"; c.Keys.RootKeyFile = "" },
		"empty key env":     func(c *Config) { c.Keys.Provider = "env"; c.Keys.RootKeyEnv = "" },
		"azure no url": func(c *Config) {
			c.Keys.Provider = "azure-kv"
			c.Keys.AzureKey = "root"
		},
		"azure no key": func(c *Config) {
			c.Keys.Provider = "azure-kv"
			c.Keys.AzureVaultURL = "https://vault.example.net"
		},
		"azure partial workload identity": func(c *Config) {
			c.Keys.Provider = "azure-kv"
			c.Keys.AzureVaultURL = "https://vault.example.net"
			c.Keys.AzureKey = "root"
			c.Keys.AzureTenantID = "tenant"
			c.Keys.AzureFederatedTokenFile = "/var/run/token"
		},
		"azure tenant without token": func(c *Config) {
			c.Keys.Provider = "azure-kv"
			c.Keys.AzureVaultURL = "https://vault.example.net"
			c.Keys.AzureKey = "root"
			c.Keys.AzureTenantID = "tenant"
		},
		"bad log level":  func(c *Config) { c.Log.Level = "trace" },
		"bad log format": func(c *Config) { c.Log.Format = "xml" },
		"email no host":  func(c *Config) { c.Email.Enabled = true; c.Email.From = "x@example.com" },
		"email no from":  func(c *Config) { c.Email.Enabled = true; c.Email.Host = "smtp.example.com" },
		"email bad port": func(c *Config) {
			c.Email.Enabled = true
			c.Email.Host = "smtp.example.com"
			c.Email.From = "x@example.com"
			c.Email.Port = 0
		},
		"email bad tls": func(c *Config) {
			c.Email.Enabled = true
			c.Email.Host = "smtp.example.com"
			c.Email.From = "x@example.com"
			c.Email.TLS = "ssl"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := Default()
			cfg.applyDerived()
			mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestBaseURLDerivation(t *testing.T) {
	cases := map[string]string{
		":8080":       "http://localhost:8080",
		"0.0.0.0:80":  "http://localhost:80",
		"127.0.0.1:9": "http://127.0.0.1:9",
	}
	for addr, want := range cases {
		cfg := Default()
		cfg.Server.Addr = addr
		cfg.applyDerived()
		if cfg.Server.BaseURL != want {
			t.Errorf("addr %q -> %q, want %q", addr, cfg.Server.BaseURL, want)
		}
	}
}

func TestDurationRoundTrip(t *testing.T) {
	var d Duration
	if err := d.UnmarshalYAML(yamlNode("90s")); err != nil {
		t.Fatal(err)
	}
	if d.Duration().Seconds() != 90 || d.String() != "1m30s" {
		t.Fatalf("duration = %v", d)
	}
	if _, err := d.MarshalYAML(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.String(), "1m") {
		t.Fatal("unexpected string")
	}
}

func TestTLSValidation(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{"off by default", map[string]string{}, ""},
		{"self-signed with https", map[string]string{"CLAVIS_TLS": "self-signed", "CLAVIS_SERVER_BASE_URL": "https://192.168.1.20"}, ""},
		{"self-signed default base URL", map[string]string{"CLAVIS_TLS": "self-signed"}, ""},
		{"self-signed needs https", map[string]string{"CLAVIS_TLS": "self-signed", "CLAVIS_SERVER_BASE_URL": "http://192.168.1.20"}, "needs an https:// base URL"},
		{"unknown mode", map[string]string{"CLAVIS_TLS": "yes"}, "must be off, self-signed, file, or acme"},
		{"file needs paths", map[string]string{"CLAVIS_TLS": "file", "CLAVIS_SERVER_BASE_URL": "https://a.example.com"}, "CLAVIS_TLS_CERT_FILE"},
		{"acme needs a name", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://192.168.1.20"}, "public domain"},
		{"acme with domain", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com"}, ""},
		{"wildcard needs dns", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DOMAINS": "*.example.com"}, "needs the DNS challenge"},
		{"dns unknown provider", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DNS": "route53", "CLAVIS_ACME_DNS_TOKEN": "x"}, "cloudflare or duckdns"},
		{"dns needs token", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DNS": "cloudflare"}, "CLAVIS_ACME_DNS_TOKEN"},
		{"dns cloudflare wildcard", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DNS": "cloudflare", "CLAVIS_ACME_DNS_TOKEN": "x", "CLAVIS_ACME_DOMAINS": "clavis.example.com,*.example.com"}, ""},
		{"duckdns other domain", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DNS": "duckdns", "CLAVIS_ACME_DNS_TOKEN": "x"}, "under duckdns.org"},
		{"duckdns ok", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://myhome.duckdns.org", "CLAVIS_ACME_DNS": "duckdns", "CLAVIS_ACME_DNS_TOKEN": "x"}, ""},
		{"dns token file missing", map[string]string{"CLAVIS_TLS": "acme", "CLAVIS_SERVER_BASE_URL": "https://clavis.example.com", "CLAVIS_ACME_DNS": "cloudflare", "CLAVIS_ACME_DNS_TOKEN_FILE": "/nonexistent/token"}, "CLAVIS_ACME_DNS_TOKEN_FILE"},
		{"short setup token", map[string]string{"CLAVIS_SETUP_TOKEN": "short"}, "at least 24"},
		{"bad owner email", map[string]string{"CLAVIS_SETUP_OWNER_EMAIL": "nope"}, "not an email"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAVIS_DATA_DIR", t.TempDir())
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load("")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if tc.name == "self-signed default base URL" && cfg.Server.BaseURL != "https://localhost:8443" {
					t.Fatalf("base URL = %s", cfg.Server.BaseURL)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestACMEDNSTokenFile(t *testing.T) {
	t.Setenv("CLAVIS_DATA_DIR", t.TempDir())
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("cf-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAVIS_TLS", "acme")
	t.Setenv("CLAVIS_SERVER_BASE_URL", "https://clavis.example.com")
	t.Setenv("CLAVIS_ACME_DNS", "cloudflare")
	t.Setenv("CLAVIS_ACME_DNS_TOKEN_FILE", token)
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.TLS.ACMEDNSToken != "cf-token" || cfg.Server.TLS.ACMEDNSWait.Duration() != 3*time.Minute {
		t.Fatalf("token=%q wait=%s", cfg.Server.TLS.ACMEDNSToken, cfg.Server.TLS.ACMEDNSWait)
	}
}

func TestOutboundAllowlistEnv(t *testing.T) {
	t.Setenv("CLAVIS_OUTBOUND_ALLOWLIST", " 192.168.100.0/24, 10.0.0.5 ,")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Security.OutboundAllowlist
	if len(got) != 2 || got[0] != "192.168.100.0/24" || got[1] != "10.0.0.5" {
		t.Fatalf("outbound allowlist = %q", got)
	}
}

func TestDSNImpliesPostgres(t *testing.T) {
	t.Setenv("CLAVIS_DB_DSN", "postgres://clavis@db/clavis")
	t.Setenv("CLAVIS_DATA_DIR", t.TempDir())
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "postgres" {
		t.Fatalf("driver = %q, want postgres", cfg.Database.Driver)
	}

	t.Setenv("CLAVIS_DB_DRIVER", "sqlite")
	cfg, err = Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Fatalf("explicit driver = %q, want sqlite", cfg.Database.Driver)
	}
}

func TestAzureKeyVaultEnv(t *testing.T) {
	t.Setenv("CLAVIS_KEY_PROVIDER", "azure-kv")
	t.Setenv("CLAVIS_AZURE_KEY_VAULT_URL", "https://vault.example.net")
	t.Setenv("CLAVIS_AZURE_KEY_VAULT_KEY", "root")
	t.Setenv("CLAVIS_AZURE_KEY_VAULT_KEY_VERSION", "v1")
	t.Setenv("CLAVIS_AZURE_TENANT_ID", "tenant-1")
	t.Setenv("CLAVIS_AZURE_CLIENT_ID", "client-1")
	t.Setenv("CLAVIS_AZURE_FEDERATED_TOKEN_FILE", "/var/run/token")
	t.Setenv("CLAVIS_AZURE_LOGIN_ENDPOINT", "https://login.example.net")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	keys := cfg.Keys
	if keys.Provider != "azure-kv" || keys.AzureVaultURL != "https://vault.example.net" ||
		keys.AzureKey != "root" || keys.AzureKeyVersion != "v1" ||
		keys.AzureTenantID != "tenant-1" || keys.AzureClientID != "client-1" ||
		keys.AzureFederatedTokenFile != "/var/run/token" ||
		keys.AzureLoginEndpoint != "https://login.example.net" {
		t.Fatalf("azure keys: %+v", keys)
	}
}

func TestAzureFederatedTokenFileDefaultsToAzureEnv(t *testing.T) {
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "/var/run/azure/token")
	t.Setenv("AZURE_TENANT_ID", "env-tenant")
	t.Setenv("AZURE_CLIENT_ID", "env-client")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.AzureFederatedTokenFile != "/var/run/azure/token" ||
		cfg.Keys.AzureTenantID != "env-tenant" || cfg.Keys.AzureClientID != "env-client" {
		t.Fatalf("azure env: %+v", cfg.Keys)
	}
}

func TestAzureTenantEnvIgnoredWithoutWorkloadIdentity(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "env-tenant")
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.AzureTenantID != "" {
		t.Fatalf("tenant should not default without a federated token file: %q", cfg.Keys.AzureTenantID)
	}
}
