package users

import (
	"context"
	"errors"
	"strings"
	"time"
)

// EmailConflict is returned by EnsureNoEmailConflict when an email is owned by
// account(s) of the wrong type for the desired insert. The conflicting users are
// included so the FR-18 promote endpoint can surface them.
type EmailConflict struct {
	Conflicts []User
	// PendingInvite is true when the conflict is an outstanding invite rather
	// than a user row. The handler surfaces this as a distinct hint so admins
	// can revoke the invite before retrying.
	PendingInvite bool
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
// In addition to existing user rows, this also blocks the email when an
// outstanding invite token (email_tokens kind='invite', not consumed, not
// expired) targets a soft-attached user with the same email — closing the
// "admin invites foo@x for site A; foo@x signs up at site B in parallel"
// race the PRD §3.2 guarantee depends on.
//
//	desiredType   • the type that will own the email after this write
//	excludeUserID • when non-empty, ignores a row with that id (used on promote)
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

	// Outstanding invite check. Schema: invites are stored as email_tokens with
	// kind='invite' linked to a pending user row created by AdminCreateUser.
	// That pending row already shows up in AnyByEmail (status<>'deleted'
	// includes pending_verification), so the conflict above will fire on it.
	// But pending users that were soft-deleted before the invite was consumed
	// would slip past; cover them via the email_tokens join below.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var pendingInvites int
	if err := q.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM email_tokens et
		  JOIN users u ON u.id = et.user_id
		 WHERE et.kind = 'invite'
		   AND et.consumed_at IS NULL
		   AND et.expires_at > ?
		   AND u.email = ?
		   AND u.id <> ?`,
		now, email, excludeUserID).Scan(&pendingInvites); err != nil {
		return err
	}
	if pendingInvites > 0 {
		return &EmailConflict{PendingInvite: true}
	}
	return nil
}
