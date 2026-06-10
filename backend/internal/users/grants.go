package users

import (
	"context"
)

// HasGrantOnSite reports whether the user holds at least one role on the given site.
func HasGrantOnSite(ctx context.Context, q DBQ, userID, siteID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM user_roles ur
		  JOIN roles r ON r.id = ur.role_id
		 WHERE ur.user_id = ? AND r.site_id = ?`, userID, siteID).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RolesOnSite returns the role keys the user holds on site (alphabetical).
func RolesOnSite(ctx context.Context, q DBQ, userID, siteID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT r.key FROM user_roles ur
		  JOIN roles r ON r.id = ur.role_id
		 WHERE ur.user_id = ? AND r.site_id = ?
		 ORDER BY r.key ASC`, userID, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AllGrants returns all grants the user holds, grouped by site key.
func AllGrants(ctx context.Context, q DBQ, userID string) (map[string][]string, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT s.key, r.key FROM user_roles ur
		  JOIN roles r ON r.id = ur.role_id
		  JOIN sites s ON s.id = r.site_id
		 WHERE ur.user_id = ?
		 ORDER BY s.key, r.key`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]string)
	for rows.Next() {
		var site, role string
		if err := rows.Scan(&site, &role); err != nil {
			return nil, err
		}
		out[site] = append(out[site], role)
	}
	return out, rows.Err()
}
