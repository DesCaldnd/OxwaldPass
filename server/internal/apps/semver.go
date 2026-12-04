package apps

import (
	"fmt"
	"strconv"
	"strings"
)

// SemVer represents a parsed Semantic Version (MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]).
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Build      string
}

// ParseSemVer parses a semantic version string with an optional leading "v".
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return SemVer{}, fmt.Errorf("apps: empty version")
	}

	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if !validIdentifiers(build, false) {
			return SemVer{}, fmt.Errorf("apps: invalid build metadata in %q", raw)
		}
	}

	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if !validIdentifiers(pre, true) {
			return SemVer{}, fmt.Errorf("apps: invalid prerelease in %q", raw)
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("apps: invalid semver %q", raw)
	}

	major, err := parseNonNegInt(parts[0])
	if err != nil {
		return SemVer{}, fmt.Errorf("apps: invalid major in %q: %w", raw, err)
	}
	minor, err := parseNonNegInt(parts[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("apps: invalid minor in %q: %w", raw, err)
	}
	patch, err := parseNonNegInt(parts[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("apps: invalid patch in %q: %w", raw, err)
	}

	return SemVer{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: pre,
		Build:      build,
	}, nil
}

// CompareSemVer compares two semantic version strings.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
// Falls back to lexicographical comparison if either string is not valid SemVer.
func CompareSemVer(a, b string) int {
	va, errA := ParseSemVer(a)
	vb, errB := ParseSemVer(b)
	if errA != nil || errB != nil {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if va.Major != vb.Major {
		return cmpInt(va.Major, vb.Major)
	}
	if va.Minor != vb.Minor {
		return cmpInt(va.Minor, vb.Minor)
	}
	if va.Patch != vb.Patch {
		return cmpInt(va.Patch, vb.Patch)
	}

	// Stable release > prerelease.
	if va.Prerelease == "" && vb.Prerelease == "" {
		return 0
	}
	if va.Prerelease == "" {
		return 1
	}
	if vb.Prerelease == "" {
		return -1
	}
	return comparePrerelease(va.Prerelease, vb.Prerelease)
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		aNumeric, bNumeric := allASCIIDigits(pa[i]), allASCIIDigits(pb[i])
		switch {
		case aNumeric && bNumeric:
			if byLength := cmpInt(len(pa[i]), len(pb[i])); byLength != 0 {
				return byLength
			}
			return strings.Compare(pa[i], pb[i])
		case aNumeric:
			return -1 // numeric identifiers have lower precedence than non-numeric
		case bNumeric:
			return 1
		default:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return cmpInt(len(pa), len(pb))
}

func parseNonNegInt(s string) (int, error) {
	if !allASCIIDigits(s) || len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("invalid non-negative int %q", s)
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid non-negative int %q", s)
	}
	return v, nil
}

func allASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func validIdentifiers(value string, rejectNumericLeadingZero bool) bool {
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" || rejectNumericLeadingZero && len(identifier) > 1 && identifier[0] == '0' && allASCIIDigits(identifier) {
			return false
		}
		for i := 0; i < len(identifier); i++ {
			ch := identifier[i]
			if !(ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// IsNewerRelease reports whether candidate is newer than baseline using build_number first,
// then semantic version comparison, then published_at timestamp.
func IsNewerRelease(candidate, baseline *ReleaseRecord) bool {
	if candidate == nil {
		return false
	}
	if baseline == nil {
		return true
	}
	if candidate.BuildNumber != baseline.BuildNumber {
		return candidate.BuildNumber > baseline.BuildNumber
	}
	if cmp := CompareSemVer(candidate.Version, baseline.Version); cmp != 0 {
		return cmp > 0
	}
	return candidate.PublishedAt.After(baseline.PublishedAt)
}
