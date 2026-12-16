package store

import (
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func eventActorLabel(event v1.Event) string {
	if event.Actor == nil {
		return ""
	}
	if strings.TrimSpace(event.Actor.Username) != "" {
		return strings.TrimSpace(event.Actor.Username)
	}
	return "uid:" + uintString(event.Actor.EUID)
}

func browserIsExternal(navigation browserNavigation, rules []DestinationRule) bool {
	flow := &v1.Flow{
		Domain:           navigation.Domain,
		DomainVisibility: v1.VisibilityKnown,
	}
	return ClassifyDestination(flow, rules) == "external"
}

func browserEvidence(navigation browserNavigation, event v1.Event) map[string]any {
	evidence := map[string]any{
		"url":                navigation.URL,
		"url_visibility":     navigation.URLVisibility,
		"url_source":         navigation.URLSource,
		"browser":            navigation.Browser,
		"destination_domain": navigation.Domain,
		"destination_port":   navigation.Port,
		"browser_event_id":   event.ID,
	}
	if navigation.TabID != "" {
		evidence["tab_id"] = navigation.TabID
	}
	if navigation.WindowID != "" {
		evidence["window_id"] = navigation.WindowID
	}
	if navigation.Title != "" {
		evidence["page_title"] = navigation.Title
	}
	if navigation.NavigationType != "" {
		evidence["navigation_type"] = navigation.NavigationType
	}
	if event.Process != nil && event.Process.Executable != "" {
		evidence["process"] = event.Process.Executable
		if evidence["program_name"] == nil {
			evidence["program_name"] = programName(event.Process.Executable)
		}
	}
	if navigation.Browser != "" {
		if _, exists := evidence["program_name"]; !exists {
			evidence["program_name"] = navigation.Browser
		}
	}
	return evidence
}

func applyBrowserNavigation(alert *Alert, navigation browserNavigation, event v1.Event, now time.Time) {
	alert.URL = navigation.URL
	alert.URLVisibility = navigation.URLVisibility
	alert.URLSource = navigation.URLSource
	alert.Browser = navigation.Browser
	alert.TabID = navigation.TabID
	alert.WindowID = navigation.WindowID
	alert.PageTitle = navigation.Title
	if alert.DestinationDomain == "" {
		alert.DestinationDomain = navigation.Domain
	}
	if alert.DestinationPort == 0 {
		alert.DestinationPort = navigation.Port
	}
	if alert.ProgramName == "" {
		alert.ProgramName = navigation.Browser
	}
	if alert.Process == "" && event.Process != nil {
		alert.Process = event.Process.Executable
	}
	alert.Evidence = mergeAlertEvidence(alert.Evidence, browserEvidence(navigation, event))
	alert.UpdatedAt = now
	if alert.Kind == "browser_external_navigation" {
		alert.LastSeenAt = now
		alert.OccurrenceCount++
		alert.Message = browserAlertMessage(navigation)
	}
	storeAlertDetails(alert)
}

func browserAlertMessage(navigation browserNavigation) string {
	message := navigation.URL
	if navigation.Browser != "" {
		message += " · " + navigation.Browser
	}
	return message
}

func newBrowserAlert(id, key string, navigation browserNavigation, event v1.Event, actor string, now time.Time) Alert {
	alert := Alert{
		ID: id, DedupeKey: key, Kind: "browser_external_navigation", Severity: "high", Status: "open",
		Title: "External browser navigation observed", Message: browserAlertMessage(navigation),
		DeviceID: event.DeviceID, Actor: actor, DestinationDomain: navigation.Domain,
		DestinationPort: navigation.Port, ProgramName: navigation.Browser,
		URL: navigation.URL, URLVisibility: navigation.URLVisibility, URLSource: navigation.URLSource,
		Browser: navigation.Browser, TabID: navigation.TabID, WindowID: navigation.WindowID,
		PageTitle: navigation.Title, FirstSeenAt: now, LastSeenAt: now, OccurrenceCount: 1,
		LastEventID: event.ID, CreatedAt: now, UpdatedAt: now,
	}
	if event.Process != nil {
		alert.Process = event.Process.Executable
		alert.PID = event.Process.PID
		if alert.ProgramName == "" {
			alert.ProgramName = programName(event.Process.Executable)
		}
	}
	alert.Evidence = browserEvidence(navigation, event)
	storeAlertDetails(&alert)
	return alert
}

func (m *MemoryStore) observeBrowser(event v1.Event, now time.Time, rules []DestinationRule) {
	navigation, ok := ParseBrowserNavigation(event)
	if !ok || !browserIsExternal(navigation, rules) {
		return
	}
	actor := eventActorLabel(event)
	var domainMatches []Alert
	var fallback []Alert
	for _, alert := range m.alerts {
		if alert.DeviceID != event.DeviceID || alert.Status == "closed" {
			continue
		}
		if actor != "" && alert.Actor != actor {
			continue
		}
		if !browserMatchesAlertProcess(alert, navigation, event) {
			continue
		}
		recent := !alert.LastSeenAt.Before(now.Add(-browserCorrelationWindow*time.Second)) ||
			!alert.UpdatedAt.Before(now.Add(-browserCorrelationWindow*time.Second))
		if !recent {
			continue
		}
		if strings.EqualFold(alert.DestinationDomain, navigation.Domain) {
			domainMatches = append(domainMatches, alert)
			continue
		}
		if alert.Kind == "external_destination" {
			fallback = append(fallback, alert)
		}
	}
	chosen := Alert{}
	found := false
	if len(domainMatches) > 0 {
		chosen = domainMatches[0]
		for _, candidate := range domainMatches[1:] {
			if candidate.LastSeenAt.After(chosen.LastSeenAt) {
				chosen = candidate
			}
		}
		found = true
	} else if len(fallback) == 1 {
		chosen = fallback[0]
		found = true
	}
	if found {
		applyBrowserNavigation(&chosen, navigation, event, now)
		m.alerts[chosen.ID] = chosen
		return
	}
	key := alertDedupeKey(event.DeviceID, actor, "browser", "", navigation.Domain)
	// Reuse an existing browser alert for the same normalized domain even if
	// its network evidence is older than the correlation window.
	for id, alert := range m.alerts {
		if alert.Kind == "browser_external_navigation" && alert.DedupeKey == key && alert.Status != "closed" {
			alert.LastSeenAt = now
			applyBrowserNavigation(&alert, navigation, event, now)
			// applyBrowserNavigation already increments the browser occurrence.
			m.alerts[id] = alert
			return
		}
	}
	id := event.ID
	m.alerts[id] = newBrowserAlert(id, key, navigation, event, actor, now)
	m.alertOrder = append(m.alertOrder, id)
}
