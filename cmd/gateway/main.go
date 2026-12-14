package main

import (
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
	Repo             string `json:"repo"`
	AccessTier       string `json:"access_tier"`
	PublicActiveURL  string `json:"public_active_url"`
	SubdomainURL     string `json:"subdomain_url"`
	GithubPagesURL   string `json:"github_pages_url"`
	GithubRepoURL    string `json:"github_repo_url"`
	LocalhostURL     string `json:"localhost_url"`
	LocalPath        string `json:"local_path"`
	SupabaseSchema   string `json:"supabase_schema"`
	HostingMode      string `json:"hosting_mode"`
	PagesOn          bool   `json:"pages_on"`
	DnsStatus        string `json:"dns_status"`
	HttpCode         string `json:"http_code"`
	Protected        bool   `json:"protected"`
	FunctionRole     string `json:"function_role"`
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

func loadCatalogFromJSON(jsonPath string) []UnifiedLinkNode {
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return defaultFallbackCatalog()
	}
	var items []UnifiedLinkNode
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		return defaultFallbackCatalog()
	}
	return items
}

func defaultFallbackCatalog() []UnifiedLinkNode {
	return []UnifiedLinkNode{
		{
			Repo:            "sim-aset-unugha",
			AccessTier:      "PUBLIC_PROTECTED",
			PublicActiveURL: "https://app.syifanur.my.id/",
			SubdomainURL:    "https://app.syifanur.my.id/",
			GithubPagesURL:  "-",
			GithubRepoURL:   "https://github.com/ghani24ep10007-spec/sim-aset-unugha",
			LocalhostURL:    "http://127.0.0.1:5173",
			LocalPath:       "E:\\Server\\Projects\\sim-aset-unugha",
			SupabaseSchema:  "akademik",
			HostingMode:     "Vercel Production",
			PagesOn:         false,
			DnsStatus:       "PROTECTED_SKIP",
			HttpCode:        "200",
			Protected:       true,
			FunctionRole:    "Inventaris & QR Aset UNUGHA",
		},
		{
			Repo:            "ghani-feature-replica-hub",
			AccessTier:      "PUBLIC",
			PublicActiveURL: "https://ghani-feature-replica-8geoqahew-ghanisyifanur-6980.vercel.app/",
			SubdomainURL:    "https://showcase.syifanur.my.id/",
			GithubPagesURL:  "https://ghani24ep10007-spec.github.io/ghani-feature-replica-hub/",
			GithubRepoURL:   "https://github.com/ghani24ep10007-spec/ghani-feature-replica-hub",
			LocalhostURL:    "http://127.0.0.1:4173",
			LocalPath:       "E:\\Server\\Projects\\ghani-feature-replica-hub",
			SupabaseSchema:  "portal",
			HostingMode:     "Vercel Production",
			PagesOn:         true,
			DnsStatus:       "PENDING_CF_DNS_EDIT",
			HttpCode:        "200",
			Protected:       false,
			FunctionRole:    "Studio Multi-Device & Replika Fitur",
		},
	}
}

func buildEthicalCrmLeads() []CrmLeadRecord {
	return []CrmLeadRecord{
		{LeadID: "CRM-2026-001", MaskedContact: "+62-812-XXXX-1104", Segment: "UMKM Ritel & Kuliner", SourceSystem: "wa-ai-super-hub + kasir-umkm", ConsentOptIn: true, EthicsStatus: "VERIFIED_OPT_IN_NO_SPAM", RecommendedLink: "https://ghani24ep10007-spec.github.io/wa-ai-super-hub/"},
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

func verifyPrivateAccessWithRust(rustURL string, token string) (bool, string) {
	if token == "" {
		return false, "Header X-Ghani-Private-Key atau Authorization: Bearer wajib diisi"
	}
	req, err := http.NewRequest("GET", rustURL+"/api/private/verify-key", nil)
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("X-Ghani-Private-Key", token)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false, "Rust Security Guard tidak terjangkau: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return true, "ok"
	}
	return false, "Kunci privat ditolak oleh Rust Security Guard (HTTP 401)"
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-Ghani-Private-Key, Content-Type")
	w.Header().Set("X-Content-Type-Options", "nosniff")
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

	mux := http.NewServeMux()

	// 1. PUBLIC HEALTH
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
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"service":       "ghani-go-unified-gateway",
			"version":       "2.0.0",
			"port":          port,
			"rust_guard":    rustURL,
			"public_links":  pubCnt,
			"private_links": privCnt,
			"total_links":   len(catalog),
			"nim":           "24EP10007",
			"timestamp":     time.Now().Format(time.RFC3339),
		})
	})

	// 2. PUBLIC ACCESS: Hanya URL publik aktif tanpa path lokal / localhost privat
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
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":       "PUBLIC_READ_ONLY",
			"owner":       "Rizqi Ghani Adinata (24EP10007)",
			"layout_hint": map[string]any{"viewport": vp, "columns": cols, "card_mode": mode, "min_touch_px": 44},
			"total_items": len(out),
			"items":       out,
		})
	})

	// 3. PUBLIC ETHICAL CRM MARKETING
	mux.HandleFunc("/api/public/crm-ethical", func(w http.ResponseWriter, r *http.Request) {
		leads := buildEthicalCrmLeads()
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":        "PUBLIC_ETHICAL_CRM",
			"framework":    "CRM & Etika Profesi Technopreneurship (SEARCC / ITE)",
			"privacy_rule": "Opt-in consent wajib, masking kontak aktif, nol spam massal",
			"total_opt_in": len(leads),
			"campaigns":    leads,
		})
	})

	// 4. PUBLIC QR PAYLOAD
	mux.HandleFunc("/api/public/qr", func(w http.ResponseWriter, r *http.Request) {
		slug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("slug")))
		if slug == "" {
			slug = "showcase"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"slug":       slug,
			"qr_target":  fmt.Sprintf("https://%s.syifanur.my.id/", slug),
			"fallback":   fmt.Sprintf("https://ghani24ep10007-spec.github.io/%s/", slug),
			"utm_source": "ghani-crm-qr-24ep10007",
		})
	})

	// 5. PUBLIC CSV EXPORT
	mux.HandleFunc("/api/public/export.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"ghani-public-links-24ep10007.csv\"")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"Repo", "AccessTier", "PublicActiveURL", "SubdomainURL", "GithubPagesURL", "SupabaseSchema", "HttpCode", "FunctionRole"})
		for _, it := range loadCatalogFromJSON(dataFile) {
			if !strings.HasPrefix(it.AccessTier, "PUBLIC") {
				continue
			}
			_ = writer.Write([]string{it.Repo, it.AccessTier, it.PublicActiveURL, it.SubdomainURL, it.GithubPagesURL, it.SupabaseSchema, it.HttpCode, it.FunctionRole})
		}
		writer.Flush()
	})

	// 6. PRIVATE ACCESS: Seluruh Link (Publik + 19 Privat + Localhost + Path Lokal) - Diverifikasi Rust Guard
	mux.HandleFunc("/api/private/links", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		ok, msg := verifyPrivateAccessWithRust(rustURL, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": msg, "scope": "PRIVATE_REQUIRED"})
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
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":       "PRIVATE_FULL_ACCESS_VERIFIED_BY_RUST",
			"owner":       "Rizqi Ghani Adinata (24EP10007)",
			"layout_hint": map[string]any{"viewport": vp, "columns": cols, "card_mode": mode},
			"total_items": len(out),
			"items":       out,
		})
	})

	// 7. PRIVATE SECURITY AUDIT PROXY -> RUST GUARD
	mux.HandleFunc("/api/private/security-audit", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		req, err := http.NewRequest("GET", rustURL+"/api/security/audit", nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if tok != "" {
			req.Header.Set("X-Ghani-Private-Key", tok)
		}
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"status": "rust_guard_offline", "detail": err.Error()})
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
	})

	// 8. PRIVATE FULL CSV EXPORT (PUBLIC + PRIVATE + LOCALHOST)
	mux.HandleFunc("/api/private/export-all.csv", func(w http.ResponseWriter, r *http.Request) {
		tok := extractRequestToken(r)
		ok, msg := verifyPrivateAccessWithRust(rustURL, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": msg})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"ghani-all-public-private-links-24ep10007.csv\"")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"Repo", "AccessTier", "PublicActiveURL", "SubdomainURL", "GithubPagesURL", "GithubRepoURL", "LocalhostURL", "LocalPath", "SupabaseSchema", "DnsStatus", "HttpCode", "Protected"})
		for _, it := range loadCatalogFromJSON(dataFile) {
			_ = writer.Write([]string{it.Repo, it.AccessTier, it.PublicActiveURL, it.SubdomainURL, it.GithubPagesURL, it.GithubRepoURL, it.LocalhostURL, it.LocalPath, it.SupabaseSchema, it.DnsStatus, it.HttpCode, fmt.Sprintf("%v", it.Protected)})
		}
		writer.Flush()
	})

	addr := "127.0.0.1:" + port
	fmt.Printf("[GO-GATEWAY v2] Aktif di http://%s | Rust Guard: %s | Katalog: %s\n", addr, rustURL, dataFile)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Printf("[ERROR] Go Gateway berhenti: %v\n", err)
		os.Exit(1)
	}
}