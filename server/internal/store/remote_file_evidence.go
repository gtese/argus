package store

const maxAlertFileNames = 50

// mergeRemoteFileEvidence preserves every distinct transferred filename while
// an RDP session alert aggregates multiple occurrences.
func mergeRemoteFileEvidence(existing, candidate map[string]any) map[string]any {
	if candidate == nil || candidate["protocol"] != "rdp" || candidate["file_name"] == nil {
		return candidate
	}
	merged := cloneEvidence(candidate)
	names := make([]string, 0, 4)
	seen := make(map[string]struct{})
	appendName := func(value string) {
		if value == "" || len(names) >= maxAlertFileNames {
			return
		}
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		names = append(names, value)
	}
	appendNames := func(value any) {
		switch items := value.(type) {
		case []string:
			for _, item := range items {
				appendName(item)
			}
		case []any:
			for _, item := range items {
				if text, ok := item.(string); ok {
					appendName(text)
				}
			}
		}
	}
	if existing != nil {
		appendNames(existing["file_names"])
		if name, ok := existing["file_name"].(string); ok {
			appendName(name)
		}
	}
	appendNames(candidate["file_names"])
	if name, ok := candidate["file_name"].(string); ok {
		appendName(name)
	}
	if len(names) > 0 {
		merged["file_names"] = names
	}
	return merged
}
