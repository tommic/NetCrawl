package server

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"netcrawler/internal/store"
)

func TestCategoryID(t *testing.T) {
	for in, want := range map[string]string{"Backup": "x-backup", "Kameras & NVR": "x-kameras-nvr", "Größe": "x-groesse", " Ü 2 ": "x-ue-2"} {
		if got := categoryID(in); got != want {
			t.Errorf("categoryID(%q) = %q, want %q", in, got, want)
		}
	}
	if id := categoryID("📷"); !strings.HasPrefix(id, "x-") || len(id) < 3 || id != categoryID("📷") {
		t.Errorf("symbol label id %q", id)
	}
}

// Custom categories and rules change the categories in the inventory and
// the export; deleting a category drops its rules.
func TestCategoryRules(t *testing.T) {
	f := newNetFixture(t)
	ctx := context.Background()
	c := withCookie(f.login())
	if resp := f.do("POST", "/api/v1/admin/networks", "application/json",
		`{"crawler_id":"lan-1","name":"Heimnetz","targets":["10.0.0.0/24"]}`, c); resp.StatusCode != http.StatusCreated {
		t.Fatalf("network: %d", resp.StatusCode)
	}
	err := f.st.UpdateInventory(ctx, 1, func(n *store.Network, hosts map[string]*store.Host) ([]string, []store.Event, error) {
		scanned := f.now
		hosts["10.0.0.5"] = &store.Host{FirstSeen: f.now, LastSeen: f.now, PortsScannedAt: &scanned, Ports: []store.HostPort{
			{Port: 8123, Service: store.Service{Name: "http", Product: "aiohttp", Version: "3.9"}},
			{Port: 8000, Service: store.Service{Name: "http", Product: "Restic REST server"}},
			{Port: 9999},
		}}
		return []string{"10.0.0.5"}, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cats := func() string {
		t.Helper()
		var out []string
		for _, p := range decode[[]HostView](t, f.do("GET", "/api/v1/admin/hosts", "", "", c))[0].Ports {
			out = append(out, p.CategoryLabel)
		}
		return strings.Join(out, ",")
	}
	if got := cats(); got != "Web,Web,Sonstiges" {
		t.Fatalf("before = %s", got)
	}

	post := func(path, body string) *http.Response {
		t.Helper()
		return f.do("POST", path, "application/json", body, c)
	}
	resp := post("/api/v1/admin/categories", `{"label":"  Backup  "}`)
	if v := decode[CategoryView](t, resp); resp.StatusCode != http.StatusCreated || v.ID != "x-backup" || v.Label != "Backup" {
		t.Fatalf("create category: %d %+v", resp.StatusCode, v)
	}
	for body, code := range map[string]int{
		`{"label":"backup"}`: http.StatusConflict,
		`{"label":"Web"}`:    http.StatusConflict,
		`{"label":""}`:       http.StatusBadRequest,
		`{"label":"` + strings.Repeat("x", 41) + `"}`: http.StatusBadRequest,
	} {
		if resp := post("/api/v1/admin/categories", body); resp.StatusCode != code {
			t.Errorf("create %s: %d, want %d", body, resp.StatusCode, code)
		}
	}

	for body, code := range map[string]int{
		`{"kind":"port","value":"8123","category":"media"}`:           http.StatusOK,
		`{"kind":"product","value":" Restic ","category":"x-backup"}`: http.StatusOK,
		`{"kind":"port","value":"9999","category":"x-backup"}`:        http.StatusOK,
		`{"kind":"port","value":"70000","category":"web"}`:            http.StatusBadRequest,
		`{"kind":"port","value":"1","category":"nope"}`:               http.StatusBadRequest,
		`{"kind":"regex","value":"x","category":"web"}`:               http.StatusBadRequest,
		`{"kind":"service","value":"","category":"web"}`:              http.StatusBadRequest,
	} {
		if resp := post("/api/v1/admin/category-rules", body); resp.StatusCode != code {
			t.Errorf("rule %s: %d, want %d", body, resp.StatusCode, code)
		}
	}
	if got := cats(); got != "Backup,Medien & Smart Home,Backup" {
		t.Errorf("with rules = %s", got)
	}

	list := decode[CategoriesView](t, f.do("GET", "/api/v1/admin/categories", "", "", c))
	restic := false
	for _, ru := range list.Rules {
		restic = restic || (ru.Kind == "product" && ru.Value == "restic" && ru.CategoryLabel == "Backup" && ru.CreatedBy == "admin")
	}
	if len(list.Rules) != 3 || !restic {
		t.Errorf("rules = %+v", list.Rules)
	}
	n := len(list.Categories)
	if list.Categories[n-1].ID != "other" || list.Categories[n-2].ID != "x-backup" || list.Categories[n-2].Builtin || list.Categories[n-2].Rules != 2 || !list.Categories[0].Builtin {
		t.Errorf("categories = %+v", list.Categories)
	}

	// The export uses the same categories.
	b, _ := io.ReadAll(f.do("GET", "/api/v1/export.txt", "", "", c).Body)
	if !strings.Contains(string(b), "### Backup\n- Restic REST server [http]: 10.0.0.5:8000") ||
		!strings.Contains(string(b), "### Medien & Smart Home\n- aiohttp 3.9 [http]: 10.0.0.5:8123") {
		t.Errorf("export:\n%s", b)
	}

	if resp := f.do("DELETE", "/api/v1/admin/categories/web", "application/json", "", c); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("delete built-in: %d", resp.StatusCode)
	}
	if resp := f.do("DELETE", "/api/v1/admin/categories/x-backup", "application/json", "", c); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if got := cats(); got != "Web,Medien & Smart Home,Sonstiges" {
		t.Errorf("after delete = %s", got)
	}
	list = decode[CategoriesView](t, f.do("GET", "/api/v1/admin/categories", "", "", c))
	if len(list.Rules) != 1 {
		t.Fatalf("rules after delete = %+v", list.Rules)
	}
	if resp := f.do("DELETE", "/api/v1/admin/category-rules/"+itoa(list.Rules[0].ID), "application/json", "", c); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete rule: %d", resp.StatusCode)
	}
	if resp := f.do("DELETE", "/api/v1/admin/category-rules/"+itoa(list.Rules[0].ID), "application/json", "", c); resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete rule again: %d", resp.StatusCode)
	}
	if got := cats(); got != "Web,Web,Sonstiges" {
		t.Errorf("after rule delete = %s", got)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
