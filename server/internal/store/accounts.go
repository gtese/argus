package store

import (
	"fmt"
	"sort"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

type accountKey struct {
	deviceID string
	uid      uint32
}

func NormalizeAccountSource(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case AccountSourceLocal:
		return AccountSourceLocal
	case AccountSourceAD:
		return AccountSourceAD
	case AccountSourceNSS:
		return AccountSourceNSS
	default:
		return AccountSourceUnknown
	}
}

func IsValidAccountSourceFilter(source string) bool {
	return source == AccountSourceLocal || source == AccountSourceAD ||
		source == AccountSourceNSS || source == AccountSourceUnknown
}

// accountFromActor converts signed event attribution into safe directory data.
// It never stores credentials or directory secrets.
func accountFromActor(deviceID, hostname string, actor *v1.Actor, at time.Time) (Account, bool) {
	if actor == nil {
		return Account{}, false
	}
	uidLabel := fmt.Sprintf("uid:%d", actor.UID)
	username := strings.TrimSpace(actor.Username)
	if username == "" || strings.HasPrefix(username, "uid:") {
		return Account{
			DeviceID: deviceID, Hostname: hostname, UID: actor.UID,
			Username: uidLabel, AccountSource: AccountSourceUnknown,
			FirstSeenAt: at, LastSeenAt: at,
		}, true
	}
	if len(username) > 255 || strings.ContainsAny(username, "\x00\r\n") {
		return Account{
			DeviceID: deviceID, Hostname: hostname, UID: actor.UID,
			Username: uidLabel, AccountSource: AccountSourceUnknown,
			FirstSeenAt: at, LastSeenAt: at,
		}, true
	}
	return Account{
		DeviceID: deviceID, Hostname: hostname, UID: actor.UID,
		Username: username, AccountSource: NormalizeAccountSource(actor.AccountSource),
		FirstSeenAt: at, LastSeenAt: at,
	}, true
}

func mergeAccount(existing, incoming Account) Account {
	if existing.DeviceID == "" {
		return incoming
	}
	merged := existing
	if merged.Hostname == "" {
		merged.Hostname = incoming.Hostname
	}
	if incoming.FirstSeenAt.Before(merged.FirstSeenAt) {
		merged.FirstSeenAt = incoming.FirstSeenAt
	}
	if incoming.LastSeenAt.After(merged.LastSeenAt) {
		merged.LastSeenAt = incoming.LastSeenAt
	}
	incomingKnown := incoming.AccountSource != AccountSourceUnknown
	existingKnown := merged.AccountSource != AccountSourceUnknown
	switch {
	case incomingKnown && !existingKnown:
		merged.Username = incoming.Username
		merged.AccountSource = incoming.AccountSource
	case incomingKnown == existingKnown && !incoming.LastSeenAt.Before(merged.LastSeenAt):
		merged.Username = incoming.Username
		merged.AccountSource = incoming.AccountSource
	}
	return merged
}

func mergeAccountActors(deviceID, hostname string, actors []*v1.Actor, at time.Time) []Account {
	accounts := make(map[uint32]Account, len(actors))
	for _, actor := range actors {
		account, ok := accountFromActor(deviceID, hostname, actor, at)
		if !ok {
			continue
		}
		accounts[account.UID] = mergeAccount(accounts[account.UID], account)
	}
	out := make([]Account, 0, len(accounts))
	for _, account := range accounts {
		out = append(out, account)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

func mergeAccountEvents(deviceID string, events []v1.Event, fallback time.Time) []Account {
	accounts := make(map[uint32]Account)
	for _, event := range events {
		at := alertObservedAt(event, fallback)
		account, ok := accountFromActor(deviceID, event.Host.Hostname, event.Actor, at)
		if !ok {
			continue
		}
		accounts[account.UID] = mergeAccount(accounts[account.UID], account)
	}
	out := make([]Account, 0, len(accounts))
	for _, account := range accounts {
		out = append(out, account)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

func accountMatchesFilter(account Account, query AccountQuery) bool {
	if query.DeviceID != "" && account.DeviceID != query.DeviceID {
		return false
	}
	if query.Source != "" && account.AccountSource != query.Source {
		return false
	}
	if query.Search == "" {
		return true
	}
	search := strings.ToLower(query.Search)
	if strings.Contains(strings.ToLower(account.Username), search) ||
		strings.Contains(strings.ToLower(account.Hostname), search) {
		return true
	}
	uidQuery := strings.TrimPrefix(search, "uid:")
	return uidQuery == fmt.Sprintf("%d", account.UID)
}

func sortAccounts(accounts []Account) {
	sort.Slice(accounts, func(i, j int) bool {
		left, right := strings.ToLower(accounts[i].Username), strings.ToLower(accounts[j].Username)
		if left != right {
			return left < right
		}
		if accounts[i].UID != accounts[j].UID {
			return accounts[i].UID < accounts[j].UID
		}
		if accounts[i].Hostname != accounts[j].Hostname {
			return accounts[i].Hostname < accounts[j].Hostname
		}
		return accounts[i].DeviceID < accounts[j].DeviceID
	})
}
