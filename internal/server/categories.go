package server

import (
	"context"
	"errors"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"netcrawler/internal/servicecat"
	"netcrawler/internal/store"
)

// Limits for custom categories and rules.
const (
	maxCategoryLabel = 40
	maxRuleValue     = 64
	maxCategories    = 50
	maxCategoryRules = 500
)

func (s *Server) registerCategoryRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/categories", s.admin(s.handleListCategories))
	mux.Handle("POST /api/v1/admin/categories", s.admin(s.handleCreateCategory))
	mux.Handle("DELETE /api/v1/admin/categories/{id}", s.admin(s.handleDeleteCategory))
	mux.Handle("POST /api/v1/admin/category-rules", s.admin(s.handlePutCategoryRule))
	mux.Handle("DELETE /api/v1/admin/category-rules/{id}", s.admin(s.handleDeleteCategoryRule))
}

// loadCategories returns the built-in categories with the administrators'
// categories and rules.
func loadCategories(ctx context.Context, st store.Store) (*servicecat.Set, error) {
	custom, err := st.ListCustomCategories(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := st.ListCategoryRules(ctx)
	if err != nil {
		return nil, err
	}
	cs := make([]servicecat.Custom, len(custom))
	for i, c := range custom {
		cs[i] = servicecat.Custom{ID: c.ID, Label: c.Label}
	}
	rs := make([]servicecat.Rule, len(rules))
	for i, r := range rules {
		rs[i] = servicecat.Rule{Kind: r.Kind, Value: r.Value, Category: r.Category}
	}
	return servicecat.NewSet(cs, rs), nil
}

// CategoryView is a service category; Rules counts the rules assigning to it.
type CategoryView struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Builtin bool   `json:"builtin"`
	Rules   int    `json:"rules"`
}

// CategoryRuleView is a rule of an administrator.
type CategoryRuleView struct {
	ID            int64     `json:"id"`
	Kind          string    `json:"kind"`
	Value         string    `json:"value"`
	Category      string    `json:"category"`
	CategoryLabel string    `json:"category_label"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

// CategoriesView lists all categories in display order and all rules.
type CategoriesView struct {
	Categories []CategoryView     `json:"categories"`
	Rules      []CategoryRuleView `json:"rules"`
}

func (s *Server) handleListCategories(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	set, err := loadCategories(ctx, s.st)
	if err != nil {
		s.internalError(w, err)
		return
	}
	rules, err := s.st.ListCategoryRules(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	count := map[string]int{}
	out := CategoriesView{Categories: []CategoryView{}, Rules: []CategoryRuleView{}}
	for _, ru := range rules {
		count[ru.Category]++
		out.Rules = append(out.Rules, CategoryRuleView{ID: ru.ID, Kind: ru.Kind, Value: ru.Value, Category: ru.Category,
			CategoryLabel: set.Label(ru.Category), CreatedBy: ru.CreatedBy, CreatedAt: ru.CreatedAt})
	}
	for _, c := range set.Order() {
		out.Categories = append(out.Categories, CategoryView{ID: c, Label: set.Label(c), Builtin: servicecat.IsBuiltin(c), Rules: count[c]})
	}
	writeJSON(w, http.StatusOK, out)
}

// categoryID derives the ID of a custom category from its label:
// "x-" plus lower-case letters and digits ("Kameras & NVR" → "x-kameras-nvr").
func categoryID(label string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(label) {
		switch r {
		case 'ä':
			b.WriteString("ae")
		case 'ö':
			b.WriteString("oe")
		case 'ü':
			b.WriteString("ue")
		case 'ß':
			b.WriteString("ss")
		default:
			if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
				b.WriteRune(r)
			} else {
				if b.Len() > 0 && !dash {
					b.WriteByte('-')
				}
				dash = true
				continue
			}
		}
		dash = false
	}
	id := strings.TrimSuffix(b.String(), "-")
	if id == "" {
		// Only symbols: a short hash of the label.
		h := fnv.New32a()
		h.Write([]byte(label))
		id = strconv.FormatUint(uint64(h.Sum32()), 36)
	}
	return "x-" + id
}

func (s *Server) handleCreateCategory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label string `json:"label"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	label := strings.Join(strings.Fields(req.Label), " ")
	if label == "" || len([]rune(label)) > maxCategoryLabel || strings.ContainsFunc(label, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, "label must be 1-40 characters")
		return
	}
	ctx := r.Context()
	existing, err := s.st.ListCustomCategories(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(existing) >= maxCategories {
		writeError(w, http.StatusBadRequest, "too many categories")
		return
	}
	for _, l := range servicecat.Labels {
		if strings.EqualFold(l, label) {
			writeError(w, http.StatusConflict, "a category with this name exists")
			return
		}
	}
	for _, c := range existing {
		if strings.EqualFold(c.Label, label) {
			writeError(w, http.StatusConflict, "a category with this name exists")
			return
		}
	}
	c := store.CustomCategory{ID: categoryID(label), Label: label, CreatedAt: s.now().UTC()}
	if err := s.st.CreateCustomCategory(ctx, c); err != nil {
		if errors.Is(err, store.ErrExists) {
			writeError(w, http.StatusConflict, "a category with this name exists")
			return
		}
		s.internalError(w, err)
		return
	}
	_ = s.st.Audit(ctx, adminFrom(ctx).Username, "category.create", map[string]any{"id": c.ID, "label": c.Label})
	writeJSON(w, http.StatusCreated, CategoryView{ID: c.ID, Label: c.Label})
}

func (s *Server) handleDeleteCategory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if servicecat.IsBuiltin(id) {
		writeError(w, http.StatusBadRequest, "built-in categories can't be deleted")
		return
	}
	if err := s.st.DeleteCustomCategory(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "unknown category")
			return
		}
		s.internalError(w, err)
		return
	}
	_ = s.st.Audit(ctx, adminFrom(ctx).Username, "category.delete", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

// normalizeRule checks a rule and returns its stored value: lower-case
// software text or protocol name, or the port number.
func normalizeRule(kind, value string) (string, error) {
	v := strings.ToLower(strings.Join(strings.Fields(value), " "))
	if v == "" || len([]rune(v)) > maxRuleValue || strings.ContainsFunc(v, unicode.IsControl) {
		return "", invalid("value must be 1-%d characters", maxRuleValue)
	}
	switch kind {
	case store.RuleKindProduct:
		return v, nil
	case store.RuleKindService:
		return strings.TrimPrefix(v, "ssl/"), nil
	case store.RuleKindPort:
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return "", invalid("port must be 1-65535")
		}
		return strconv.Itoa(p), nil
	}
	return "", invalid("kind must be product, service or port")
}

func (s *Server) handlePutCategoryRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string `json:"kind"`
		Value    string `json:"value"`
		Category string `json:"category"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	value, err := normalizeRule(req.Kind, req.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	set, err := loadCategories(ctx, s.st)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !contains(set.Order(), req.Category) {
		writeError(w, http.StatusBadRequest, "unknown category")
		return
	}
	rules, err := s.st.ListCategoryRules(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if len(rules) >= maxCategoryRules {
		writeError(w, http.StatusBadRequest, "too many rules")
		return
	}
	actor := adminFrom(ctx).Username
	rule := store.CategoryRule{Kind: req.Kind, Value: value, Category: req.Category, CreatedBy: actor, CreatedAt: s.now().UTC()}
	if rule.ID, err = s.st.PutCategoryRule(ctx, rule); err != nil {
		s.internalError(w, err)
		return
	}
	_ = s.st.Audit(ctx, actor, "category_rule.put", map[string]any{"id": rule.ID, "kind": rule.Kind, "value": rule.Value, "category": rule.Category})
	writeJSON(w, http.StatusOK, CategoryRuleView{ID: rule.ID, Kind: rule.Kind, Value: rule.Value, Category: rule.Category,
		CategoryLabel: set.Label(rule.Category), CreatedBy: actor, CreatedAt: rule.CreatedAt})
}

func (s *Server) handleDeleteCategoryRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown rule")
		return
	}
	if err := s.st.DeleteCategoryRule(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "unknown rule")
			return
		}
		s.internalError(w, err)
		return
	}
	_ = s.st.Audit(ctx, adminFrom(ctx).Username, "category_rule.delete", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
