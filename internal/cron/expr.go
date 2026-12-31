package cron

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CronExpr represents a compiled 5-field cron expression (minute hour dom month dow).
type CronExpr struct {
	minutes [60]bool
	hours   [24]bool
	doms    [32]bool // 1..31
	months  [13]bool // 1..12
	dows    [7]bool  // 0=Sunday .. 6=Saturday
	domWild bool
	dowWild bool
}

// ParseCronExpr parses a standard 5-field cron expression (min hour dom month dow).
// Supports `*`, values, ranges (`a-b`), lists (`a,b`), steps (`*/n`, `a-b/n`, `a/n`),
// and weekday 7 as Sunday.
func ParseCronExpr(expr string) (*CronExpr, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron expr %q: expected 5 fields, got %d", expr, len(fields))
	}
	c := &CronExpr{
		domWild: fields[2] == "*",
		dowWild: fields[4] == "*",
	}
	if err := parseCronField(fields[0], 0, 59, false, c.minutes[:]); err != nil {
		return nil, fmt.Errorf("cron expr %q minute: %w", expr, err)
	}
	if err := parseCronField(fields[1], 0, 23, false, c.hours[:]); err != nil {
		return nil, fmt.Errorf("cron expr %q hour: %w", expr, err)
	}
	if err := parseCronField(fields[2], 1, 31, false, c.doms[:]); err != nil {
		return nil, fmt.Errorf("cron expr %q dom: %w", expr, err)
	}
	if err := parseCronField(fields[3], 1, 12, false, c.months[:]); err != nil {
		return nil, fmt.Errorf("cron expr %q month: %w", expr, err)
	}
	if err := parseCronField(fields[4], 0, 6, true, c.dows[:]); err != nil {
		return nil, fmt.Errorf("cron expr %q dow: %w", expr, err)
	}
	return c, nil
}

func parseCronField(field string, minVal, maxVal int, isDOW bool, dst []bool) error {
	parts := strings.Split(field, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return fmt.Errorf("empty list item in %q", field)
		}
		step := 1
		rangeStr := part
		if idx := strings.IndexByte(part, '/'); idx >= 0 {
			rangeStr = part[:idx]
			stepStr := part[idx+1:]
			n, err := strconv.Atoi(stepStr)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid step %q", stepStr)
			}
			step = n
		}

		var start, end int
		if rangeStr == "*" {
			start, end = minVal, maxVal
		} else if dashIdx := strings.IndexByte(rangeStr, '-'); dashIdx >= 0 {
			a, err1 := parseCronNum(rangeStr[:dashIdx], minVal, maxVal, isDOW)
			b, err2 := parseCronNum(rangeStr[dashIdx+1:], minVal, maxVal, isDOW)
			if err1 != nil || err2 != nil || a > b {
				return fmt.Errorf("invalid range %q", rangeStr)
			}
			start, end = a, b
		} else {
			v, err := parseCronNum(rangeStr, minVal, maxVal, isDOW)
			if err != nil {
				return err
			}
			start = v
			if strings.ContainsRune(part, '/') {
				end = maxVal
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			idx := v
			if isDOW && idx == 7 {
				idx = 0
			}
			if idx >= minVal && idx <= maxVal {
				dst[idx] = true
			}
		}
	}
	return nil
}

func parseCronNum(s string, minVal, maxVal int, isDOW bool) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("invalid number %q", s)
	}
	if isDOW && v == 7 {
		return 7, nil
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d..%d]", v, minVal, maxVal)
	}
	return v, nil
}

// Next returns the first instant strictly after `after` matching the cron expression.
// Searches up to 5 years ahead to handle leap-day schedules cleanly.
func (c *CronExpr) Next(after time.Time) (time.Time, bool) {
	t := after.Truncate(time.Minute).Add(time.Minute)
	limit := after.Add(5 * 366 * 24 * time.Hour)

	for t.Before(limit) {
		if !c.months[int(t.Month())] {
			// Jump to start of next month.
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		domMatch := c.doms[t.Day()]
		dowMatch := c.dows[int(t.Weekday())]
		var dayOK bool
		switch {
		case c.domWild && c.dowWild:
			dayOK = true
		case c.domWild:
			dayOK = dowMatch
		case c.dowWild:
			dayOK = domMatch
		default:
			// Standard Vixie cron semantics: OR when both DOM and DOW are restricted.
			dayOK = domMatch || dowMatch
		}
		if !dayOK {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !c.hours[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if !c.minutes[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t, true
	}
	return time.Time{}, false
}

// computeNextRun evaluates a schedule string and returns (nextRun, isOneShot, err).
// Supports:
//   - "once:<RFC3339>"
//   - "@hourly", "@daily", "@weekly", "@every <dur>"
//   - Go duration strings (e.g. "5m", "1h")
//   - Standard 5-field cron expressions ("min hour dom month dow")
func computeNextRun(sched string, now time.Time) (time.Time, bool, error) {
	s := strings.TrimSpace(sched)
	if strings.HasPrefix(s, "once:") {
		raw := strings.TrimSpace(strings.TrimPrefix(s, "once:"))
		if t, ok := parseTime(raw); ok {
			return t, true, nil
		}
		return time.Time{}, true, fmt.Errorf("invalid once timestamp %q", raw)
	}
	if d, err := parseScheduleInterval(s); err == nil {
		return now.Add(d), false, nil
	}
	expr, err := ParseCronExpr(s)
	if err != nil {
		return time.Time{}, false, err
	}
	next, ok := expr.Next(now)
	if !ok {
		return time.Time{}, false, fmt.Errorf("cron expr %q has no upcoming occurrence", s)
	}
	return next, false, nil
}
