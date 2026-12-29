package config

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var durationPart = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)(d|h|m|s)`)

// Duration is a YAML/JSON friendly duration supporting day suffixes such as 7d.
type Duration struct {
	time.Duration
}

func (d Duration) MarshalYAML() (any, error) { return FormatDuration(d.Duration), nil }

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a scalar")
	}
	parsed, err := ParseDuration(node.Value)
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

// ParseDuration parses combinations of d, h, m and s with optional decimals.
func ParseDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, fmt.Errorf("duration is empty")
	}
	matches := durationPart.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return 0, fmt.Errorf("invalid duration %q (use e.g. 15m, 1h, 24h or 7d)", value)
	}
	var total float64
	pos := 0
	for _, m := range matches {
		if m[0] != pos {
			return 0, fmt.Errorf("invalid duration %q", value)
		}
		pos = m[1]
		n, err := strconv.ParseFloat(value[m[2]:m[3]], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", value, err)
		}
		var unit float64
		switch value[m[4]:m[5]] {
		case "d":
			unit = float64(24 * time.Hour)
		case "h":
			unit = float64(time.Hour)
		case "m":
			unit = float64(time.Minute)
		case "s":
			unit = float64(time.Second)
		}
		total += n * unit
	}
	if pos != len(value) {
		return 0, fmt.Errorf("invalid duration %q", value)
	}
	if total <= 0 || total > float64(math.MaxInt64) {
		return 0, fmt.Errorf("duration %q out of range", value)
	}
	return time.Duration(total), nil
}

// FormatDuration renders a duration compactly, using days when exact.
func FormatDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	}
	s := d.String()
	s = strings.TrimSuffix(s, "0s")
	s = strings.TrimSuffix(s, "0m")
	if s == "" {
		return "0s"
	}
	return s
}
