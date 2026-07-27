package users

import (
	"context"
	"errors"
	"strings"
)

// EmailConflict is returned by EnsureNoEmailConflict when an email is owned by
// account(s) of the wrong type for the desired insert. The conflicting users are
// included so the FR-18 promote endpoint can surface them.
type EmailConflict struct {
	Conflicts []User
}

func (e *EmailConflict) Error() string { return "email_in_use" }

// IsConflict reports whether err is an EmailConflict.
func IsConflict(err error) bool {
	var c *EmailConflict
	return errors.As(err, &c)
}

// EnsureNoEmailConflict implements the cross-type uniqueness rule from PRD §3.2.
// It MUST be called inside the same tx that will insert/update the user; the two
// partial unique indexes are backstops but cannot express the cross-type case.
//
// Only live rows count: AnyByEmail already excludes soft-deleted users, so a
// soft-deleted account (and any stale invite it still carries) never reserves
// its email — an admin can re-invite or restore it (PRD FR-12). A live pending
// invite is itself a non-deleted user row, so it is still caught here.
//
//	desiredType   • the type that will own the email after this write
//	excludeUserID • when non-empty, ignores a row with that id (used on promote/restore)
//	desiredSiteID • only used when desiredType=single_site
func EnsureNoEmailConflict(ctx context.Context, q DBQ, email string, desiredType Type, desiredSiteID string, excludeUserID string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	rows, err := AnyByEmail(ctx, q, email)
	if err != nil {
		return err
	}
	var conflicts []User
	for _, u := range rows {
		if u.ID == excludeUserID {
			continue
		}
		switch desiredType {
		case Superuser, MultiSite:
			// A global account requires the email be globally free.
			conflicts = append(conflicts, u)
		case SingleSite:
			// A new single_site must not collide with any global, OR with
			// another single_site on the SAME site.
			if u.Type == Superuser || u.Type == MultiSite {
				conflicts = append(conflicts, u)
				continue
			}
			if u.Type == SingleSite && u.SiteID.Valid && u.SiteID.String == desiredSiteID {
				conflicts = append(conflicts, u)
			}
		}
	}
	if len(conflicts) > 0 {
		return &EmailConflict{Conflicts: conflicts}
	}
	return nil
}
