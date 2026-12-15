package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strconv"

	"github.com/gtese/argus/server/internal/store"
)

func (s *server) authenticateReleaseDevice(w http.ResponseWriter, r *http.Request) (store.Device, bool) {
	if r.Header.Get("X-Argus-Client-Verify") != "SUCCESS" {
		writeError(w, http.StatusUnauthorized, "mtls_required", "verified client certificate required")
		return store.Device{}, false
	}
	clientID := normalizeCN(r.Header.Get("X-Argus-Client-CN"))
	if clientID == "" || !uuidPattern.MatchString(clientID) {
		writeError(w, http.StatusUnauthorized, "mtls_required", "client identity missing or invalid")
		return store.Device{}, false
	}
	device, err := s.Store.GetDevice(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unknown_device", "device is not enrolled")
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not load device")
		}
		return store.Device{}, false
	}
	return device, true
}

func (s *server) currentAgentRelease(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticateReleaseDevice(w, r); !ok {
		return
	}
	if s.Release == nil || len(s.Release.Manifest) == 0 {
		writeError(w, http.StatusServiceUnavailable, "release_unavailable", "no signed agent release is configured")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.Release.Manifest)))
	w.Header().Set("X-Argus-Release-Version", s.Release.Release.Version)
	w.Header().Set("X-Argus-Release-Signature", s.Release.SignatureBase64)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.Release.Manifest)
}

func (s *server) agentReleaseArtifact(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticateReleaseDevice(w, r); !ok {
		return
	}
	if s.Release == nil {
		writeError(w, http.StatusServiceUnavailable, "release_unavailable", "no signed agent release is configured")
		return
	}
	version := r.PathValue("version")
	name := r.PathValue("name")
	if version != s.Release.Release.Version {
		writeError(w, http.StatusNotFound, "release_not_found", "release version is not active")
		return
	}
	data, ok := s.Release.Artifact(name)
	if !ok {
		writeError(w, http.StatusNotFound, "artifact_not_found", "artifact is not part of the signed release")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Argus-Release-Version", version)
	w.Header().Set("X-Argus-Artifact-SHA256", s.Release.ArtifactSHA256[name])
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *server) releaseStatus(w http.ResponseWriter, r *http.Request, _ string) {
	devices, err := s.Store.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load release status")
		return
	}
	deployed := make(map[string]int)
	states := make(map[string]int)
	previousSet := make(map[string]struct{})
	failedSet := make(map[string]struct{})
	upToDate, outdated := 0, 0
	var rollbackTotal uint64
	currentVersion := ""
	if s.Release != nil {
		currentVersion = s.Release.Release.Version
	}
	for _, device := range devices {
		version := device.AgentVersion
		if version == "" {
			version = "unknown"
		}
		deployed[version]++
		state := device.UpdateState
		if state == "" {
			state = "unknown"
		}
		states[state]++
		if device.PreviousVersion != "" {
			previousSet[device.PreviousVersion] = struct{}{}
		}
		switch state {
		case "failed", "rolled_back", "rollback", "degraded":
			if device.UpdateTargetVersion != "" {
				failedSet[device.UpdateTargetVersion] = struct{}{}
			} else if device.PreviousVersion != "" {
				failedSet[device.PreviousVersion] = struct{}{}
			}
		}
		if currentVersion != "" {
			if device.AgentVersion == currentVersion {
				upToDate++
			} else {
				outdated++
			}
		}
		rollbackTotal += uint64(device.RollbackCount)
	}
	var releaseView any
	if s.Release != nil {
		releaseView = map[string]any{
			"version": s.Release.Release.Version, "os": s.Release.Release.OS,
			"arch": s.Release.Release.Arch, "published_at": s.Release.Release.PublishedAt,
			"agent_sha256":   s.Release.Release.AgentSHA256,
			"service_sha256": s.Release.Release.ServiceSHA256,
			"ca_sha256":      s.Release.Release.CASHA256,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"release": releaseView, "current_version": currentVersion,
		"deployed_versions": deployed, "update_states": states,
		"previous_versions": sortedKeys(previousSet), "failed_versions": sortedKeys(failedSet),
		"up_to_date_devices": upToDate, "outdated_devices": outdated,
		"rollback_count": rollbackTotal, "devices": devices,
	})
}

func sortedKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
