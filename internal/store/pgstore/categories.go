package pgstore

import (
	"context"

	"netcrawler/internal/store"
)

func (s *Store) ListCustomCategories(ctx context.Context) ([]store.CustomCategory, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, label, created_at FROM service_categories ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.CustomCategory
	for rows.Next() {
		var c store.CustomCategory
		if err := rows.Scan(&c.ID, &c.Label, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CreateCustomCategory(ctx context.Context, c store.CustomCategory) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO service_categories (id, label, created_at) VALUES ($1, $2, $3)`, c.ID, c.Label, c.CreatedAt)
	if isUniqueViolation(err) {
		return store.ErrExists
	}
	return err
}

func (s *Store) DeleteCustomCategory(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM service_categories WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM category_rules WHERE category = $1`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ListCategoryRules(ctx context.Context) ([]store.CategoryRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, kind, value, category, created_by, created_at FROM category_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.CategoryRule
	for rows.Next() {
		var r store.CategoryRule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Value, &r.Category, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PutCategoryRule(ctx context.Context, r store.CategoryRule) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO category_rules (kind, value, category, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (kind, value) DO UPDATE SET category = EXCLUDED.category, created_by = EXCLUDED.created_by,
			created_at = EXCLUDED.created_at
		RETURNING id`, r.Kind, r.Value, r.Category, r.CreatedBy, r.CreatedAt).Scan(&id)
	return id, err
}

func (s *Store) DeleteCategoryRule(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM category_rules WHERE id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return err
}
