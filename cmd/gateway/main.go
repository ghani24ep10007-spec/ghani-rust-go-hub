package main

import (
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type UnifiedLinkNode struct {
	Repo            string `json:"repo"`
	AccessTier      string `json:"access_tier"`
	PublicActiveURL string `json:"public_active_url"`
	SubdomainURL    string `json:"subdomain_url"`
	GithubPagesURL  string `json:"github_pages_url"`
	GithubRepoURL   string `json:"github_repo_url"`
	LocalhostURL    string `json:"localhost_url"`
	LocalPath       string `json:"local_path"`
	SupabaseSchema  string `json:"supabase_schema"`
	HostingMode     string `json:"hosting_mode"`
	PagesOn         bool   `json:"pages_on"`
	DnsStatus       string `json:"dns_status"`
	HttpCode        string `json:"http_code"`
	Protected       bool   `json:"protected"`
	FunctionRole    string `json:"function_role"`
	Recommendation  string `json:"recommendation"`
}

type PublicLinkView struct {
	Repo            string `json:"repo"`
	AccessTier      string `json:"access_tier"`
	PublicActiveURL string `json:"public_active_url"`
	SubdomainURL    string `json:"subdomain_url"`
	GithubPagesURL  string `json:"github_pages_url"`
	SupabaseSchema  string `json:"supabase_schema"`
	HostingMode     string `json:"hosting_mode"`
	HttpCode        string `json:"http_code"`
	FunctionRole    string `json:"function_role"`
	Recommendation  string `json:"recommendation"`
}

type CrmLeadRecord struct {
	LeadID          string `json:"lead_id"`
	MaskedContact   string `json:"masked_contact"`
	Segment         string `json:"segment"`
	SourceSystem    string `json:"source_system"`
	ConsentOptIn    bool   `json:"consent_opt_in"`
	EthicsStatus    string `json:"ethics_status"`
	RecommendedLink string `json:"recommended_link"`
}

func loadLocalPrivateKey() string {
	if val := strings.TrimSpace(os.Getenv("GHANI_PRIVATE_KEY")); val != "" {
		return val
	}
	vault := strings.TrimSpace(os.Getenv("GHANI_PRIVATE_VAULT"))
	if vault == "" {
		vault = "E:\\Server\\Integration\\rustgo-private.env"
	}
	raw, err := os.ReadFile(vault)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "GHANI_PRIVATE_KEY=") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "GHANI_PRIVATE_KEY=")), "\"'")
		}
	}
	return ""
}

func loadCatalogFromJSON(jsonPath string) []UnifiedLinkNode {
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return []UnifiedLinkNode{}
	}
	var items []UnifiedLinkNode
	if err := json.Unmarshal(raw, &items); err != nil {
		return []UnifiedLinkNode{}
	}
	return items
}

func buildEthicalCrmLeads() []CrmLeadRecord {
	return []CrmLeadRecord{
		{LeadID: "CRM-2026-001", MaskedContact: "+62-812-XXXX-1104", Segment: "UMKM Ritel & Kuliner", SourceSystem: "wa-ai-super-hub + kasir-umkm", ConsentOptIn: true, EthicsStatus: "VERIFIED_OPT_IN_NO_SPAM", RecommendedLink: "https://ghani24ep10007-spec.github.io/catat-keuangan/"},
		{LeadID: "CRM-2026-002", MaskedContact: "+62-857-XXXX-4490", Segment: "Instansi Pendidikan & Lab", SourceSystem: "corp-intel-hub + sim-aset-unugha", ConsentOptIn: true, EthicsStatus: "VERIFIED_OPT_IN_NO_SPAM", RecommendedLink: "https://app.syifanur.my.id/"},
		{LeadID: "CRM-2026-003", MaskedContact: "+62-821-XXXX-7782", Segment: "Klien Digital & Katalog", SourceSystem: "faqih-gateway-hub + TokoBaju-Ghani", ConsentOptIn: true, EthicsStatus: "VERIFIED_OPT_IN_NO_SPAM", RecommendedLink: "https://ghani24ep10007-spec.github.io/TokoBaju-Ghani/"},
	}
}

func viewportLayout(vp string) (string, int, string) {
	switch strings.ToLower(strings.TrimSpace(vp)) {
	case "mobile-360":
		return "mobile-360", 1, "compact"
	case "tablet-768":
		return "tablet-768", 2, "balanced"
	case "desktop-1920":
		return "desktop-1920", 4, "matrix"
	default:
		return "laptop-1366", 3, "detailed"
	}
}

func extractRequestToken(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-Ghani-Private-Key")); k != "" {
		return k
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// Dual-Layer Auth Verification: Primer via Rust Guard (:9091), Fallback Constant-Time di Go bila Rust offline
func verifyPrivateAccess(rustURL string, expectedLocalKey string, token string) (bool, string, string) {
	if token == "" {
		return false, "none", "Header X-Ghani-Private-Key atau Authorization: Bearer wajib diisi"
	}

	req, err := http.NewRequest("GET", rustURL+"/api/private/verify-key", nil)
	if err == nil {
		req.Header.Set("X-Ghani-Private-Key", token)
		client := &http.Client{Timeout: 2 * time.Second}
		resp, doErr := client.Do(req)
		if doErr == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true, "rust-guard", "ok"
			}
			return false, "rust-guard", "Kunci privat ditolak oleh Rust Security Guard (HTTP 401)"
		}
	}

	if expectedLocalKey != "" && len(token) == len(expectedLocalKey) && subtle.ConstantTimeCompare([]byte(token), []byte(expectedLocalKey)) == 1 {
		return true, "go-constant-time-fallback", "ok (Rust Guard offline, diverifikasi lokal oleh Go)"
	}
	return false, "go-constant-time-fallback", "Kunci privat tidak valid (HTTP 401)"
}

func writeJSON(w http.ResponseWriter, code int, verifier string, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-Ghani-Private-Key, Content-Type")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if verifier != "" {
		w.Header().Set("X-Auth-Verifier", verifier)
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func main() {
	port := os.Getenv("GO_GATEWAY_PORT")
	if port == "" {
		port = "9090"
	}
	rustURL := os.Getenv("RUST_GUARD_URL")
	if rustURL == "" {
		rustURL = "http://127.0.0.1:9091"
	}
	dataFile := os.Getenv("GHANI_CATALOG_JSON")
	if dataFile == "" {
		dataFile = filepath.Join("E:\\Server\\Projects\\ghani-rust-go-hub\\data", "unified-links.json")
	}
	localKey := loadLocalPrivateKey()

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		catalog := loadCatalogFromJSON(dataFile)
		pubCnt := 0
		privCnt := 0
		for _, n := range catalog {
			if strings.HasPrefix(n.AccessTier, "PUBLIC") {
				pubCnt++
			} else {
				privCnt++
			}
		}
		writeJSON(w, http.StatusOK, "public", map[string]any{
			"status":        "ok",
			"service":       "ghani-go-unified-gateway",
			"version":       "3.0.0",
			"port":          port,
			"rust_guard":    rustURL,
			"public_links":  pubCnt,
			"private_links": privCnt,
			"total_links":   len(catalog),
			"nim":           "24EP10007",
			"timestamp":     time.Now().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/api/public/links", func(w http.ResponseWriter, r *http.Request) {
		schemaF := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("schema")))
		qF := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		vp, cols, mode := viewportLayout(r.URL.Query().Get("viewport"))

		catalog := loadCatalogFromJSON(dataFile)
		out := make([]PublicLinkView, 0)
		for _, item := range catalog {
			if !strings.HasPrefix(item.AccessTier, "PUBLIC") {
				continue
			}
			if schemaF != "" && strings.ToLower(item.SupabaseSchema) != schemaF {
				continue
			}
			if qF != "" {
				hay := strings.ToLower(item.Repo + " " + item.SubdomainURL + " " + item.FunctionRole)
				if !strings.Contains(hay, qF) {
					continue
				}
			}
			out = append(out, PublicLinkView{
				Repo:            item.Repo,
				AccessTier:      item.AccessTier,
				PublicActiveURL: item.PublicActiveURL,
				SubdomainURL:    item.SubdomainURL,
				GithubPagesURL:  item.GithubPagesURL,
				SupabaseSchema:  item.SupabaseSchema,
				HostingMode:     item.HostingMode,
				HttpCode:        item.HttpCode,
				FunctionRole:    item.FunctionRole,
				Recommendation:  item.Recommendation,
			})
		}
		writeJSON(w, http.StatusOK, "public", map[string]any{
			"scope":       "PUBLIC_READ_ONLY",
			"owner":       "Rizqi Ghani Adinata (24EP10007)",
			"layout_hint": map[string]any{"viewport": vp, "columns": cols, "card_mode": mode, "min_touch_px": 44},
			"total_items": len(out),
			"items":       out,
		})
	})

	mux.HandleFunc("/api/public/crm-ethical", func(w http.ResponseWriter, r *http.Request) {
		leads := buildEthicalCrmLeads()
		writeJSON(w, http.StatusOK, "public", map[string]any{
			"scope":        "PUBLIC_ETHICAL_CRM",
			"framework":    "CRM & Etika Profesi Technopreneurship (SEARCC / ITE)",
			"privacy_rule": "Opt-in consent wajib, masking kontak aktif, nol spam massal",
			"total_opt_in": len(leads),
			"campaigns":    leads,
		})
	})

	mux.HandleFunc("/api/public/qr", func(w http.ResponseWriter, r *http.Request) {
		slug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("slug")))
		if slug == "" {
			slug = "showcase"
		}
		writeJSON(w, http.StatusOK, "public", map[string]any{
			"slug":       slug,
			"qr_target":  fmt.Sprintf("https://%s.syifanur.my.id/", slug),
			"fallback":   fmt.Sprintf("https://ghani24ep10007-spec.github.io/%s/", slug),
			"utm_source": "ghani-crm-qr-24ep10007",
		})
	})

	mux.HandleFunc("/api/public/export.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"ghani-public-links-24ep10007.csv\"")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"Repo", "AccessTier", "PublicActiveURL", "SubdomainURL", "GithubPagesURL", "SupabaseSchema", "HttpCode", "Recommendation"})
		for _, it := range loadCatalogFromJSON(dataFile) {
			if !strings.HasPrefix(it.AccessTier, "PUBLIC") {
				continue
			}
			_ = writer.Write([]string{it.Repo, it.AccessTier, it.PublicActiveURL, it.SubdomainURL, it.GithubPagesURL, it.SupabaseSchema, it.HttpCode, it.Recommendation})
		}
		writer.Flush()
	})

	mux.HandleFunc("/api/private/links", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		ok, verifier, msg := verifyPrivateAccess(rustURL, localKey, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, verifier, map[string]any{"error": msg, "scope": "PRIVATE_REQUIRED"})
			return
		}
		tierF := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("tier")))
		schemaF := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("schema")))
		vp, cols, mode := viewportLayout(r.URL.Query().Get("viewport"))

		catalog := loadCatalogFromJSON(dataFile)
		out := make([]UnifiedLinkNode, 0, len(catalog))
		for _, item := range catalog {
			if tierF != "" && !strings.Contains(strings.ToUpper(item.AccessTier), tierF) {
				continue
			}
			if schemaF != "" && strings.ToLower(item.SupabaseSchema) != schemaF {
				continue
			}
			out = append(out, item)
		}
		writeJSON(w, http.StatusOK, verifier, map[string]any{
			"scope":       "PRIVATE_FULL_ACCESS",
			"verifier":    verifier,
			"owner":       "Rizqi Ghani Adinata (24EP10007)",
			"layout_hint": map[string]any{"viewport": vp, "columns": cols, "card_mode": mode},
			"total_items": len(out),
			"items":       out,
		})
	})

	mux.HandleFunc("/api/private/security-audit", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		ok, verifier, msg := verifyPrivateAccess(rustURL, localKey, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, verifier, map[string]any{"error": msg})
			return
		}
		req, err := http.NewRequest("GET", rustURL+"/api/security/audit", nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, verifier, map[string]any{"error": err.Error()})
			return
		}
		req.Header.Set("X-Ghani-Private-Key", tok)
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, verifier, map[string]any{
				"status":   "rust_guard_offline",
				"verifier": verifier,
				"detail":   "Rust Guard (:9091) belum aktif. Periksa E:\\24ep1007 - RIZQI GHANI ADINATA (SI)\\docs\\RUST-BUILD-LOG.txt",
			})
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Auth-Verifier", verifier)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
	})

	mux.HandleFunc("/api/private/export-all.csv", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		ok, verifier, msg := verifyPrivateAccess(rustURL, localKey, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, verifier, map[string]any{"error": msg})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"ghani-all-public-private-links-24ep10007.csv\"")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"Repo", "AccessTier", "PublicActiveURL", "SubdomainURL", "GithubPagesURL", "GithubRepoURL", "LocalhostURL", "LocalPath", "SupabaseSchema", "DnsStatus", "HttpCode", "Recommendation"})
		for _, it := range loadCatalogFromJSON(dataFile) {
			_ = writer.Write([]string{it.Repo, it.AccessTier, it.PublicActiveURL, it.SubdomainURL, it.GithubPagesURL, it.GithubRepoURL, it.LocalhostURL, it.LocalPath, it.SupabaseSchema, it.DnsStatus, it.HttpCode, it.Recommendation})
		}
		writer.Flush()
	})

	addr := "127.0.0.1:" + port
	fmt.Printf("[GO-GATEWAY v3] Aktif di http://%s | Rust Guard: %s | Katalog: %s\n", addr, rustURL, dataFile)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Printf("[ERROR] Go Gateway berhenti: %v\n", err)
		os.Exit(1)
	}
}