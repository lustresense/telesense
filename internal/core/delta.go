package core

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	memoryDeltaHead = "[System: Saved memory changed after you last saw it in this conversation. What changed is listed below and supersedes the earlier copy.]"
	memoryArrow     = " -> "

	skillsDeltaPrefix        = "[System: The skills available in this conversation changed after its system prompt was built."
	skillsDeltaAddedHead     = "Now available (load with skill_view(name) when relevant, like the skills listed in the system prompt):"
	skillsDeltaRemovedHead   = "No longer available:"
	skillsDeltaAccurateAgain = " The skills listed in the system prompt are accurate again; earlier skill-change notes are superseded."
)

func memoryTargetLabel(target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "user", "user.md":
		return "user profile"
	default:
		return "memory"
	}
}

func tokenJaccardDice(a, b string) float64 {
	ta := strings.Fields(strings.ToLower(a))
	tb := strings.Fields(strings.ToLower(b))
	if len(ta) == 0 && len(tb) == 0 {
		return 1.0
	}
	setA := make(map[string]bool, len(ta))
	for _, w := range ta {
		setA[w] = true
	}
	setB := make(map[string]bool, len(tb))
	for _, w := range tb {
		setB[w] = true
	}
	inter := 0
	for w := range setA {
		if setB[w] {
			inter++
		}
	}
	// Matches Hermes memory_delta.py _similar(): 2*|A∩B| / (|A|+|B|)
	return 2.0 * float64(inter) / float64(len(setA)+len(setB))
}

func uniqueOrdered(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ComputeMemoryDelta formats a mid-session memory change note matching Hermes memory_delta.py.
// Returns "" if knownEntries and currentEntries are identical.
func ComputeMemoryDelta(target string, knownEntries, currentEntries []string) string {
	label := memoryTargetLabel(target)
	before := uniqueOrdered(knownEntries)
	after := uniqueOrdered(currentEntries)

	beforeSet := make(map[string]bool, len(before))
	for _, e := range before {
		beforeSet[e] = true
	}
	afterSet := make(map[string]bool, len(after))
	for _, e := range after {
		afterSet[e] = true
	}

	var added []string
	for _, e := range after {
		if !beforeSet[e] {
			added = append(added, e)
		}
	}

	var lines []string
	for _, old := range before {
		if afterSet[old] {
			continue
		}
		bestIdx := -1
		bestScore := 0.0
		for i, candidate := range added {
			score := tokenJaccardDice(old, candidate)
			if score > bestScore {
				bestScore = score
				bestIdx = i
			}
		}
		if bestIdx >= 0 && bestScore >= 0.5 {
			replacement := added[bestIdx]
			added = append(added[:bestIdx], added[bestIdx+1:]...)
			lines = append(lines, fmt.Sprintf("\nChanged in %s: %s%s%s",
				label, jsonString(old), memoryArrow, jsonString(replacement)))
		} else {
			lines = append(lines, fmt.Sprintf("\nRemoved from %s: %s", label, jsonString(old)))
		}
	}
	for _, e := range added {
		lines = append(lines, fmt.Sprintf("\nAdded to %s: %s", label, jsonString(e)))
	}
	if len(lines) == 0 {
		return ""
	}
	diff := strings.Join(lines, "")
	allLine := fmt.Sprintf("\nEverything now in %s: %s", label, jsonString(after))
	if len(allLine) < len(diff) {
		return memoryDeltaHead + allLine
	}
	return memoryDeltaHead + diff
}

// ComputeSkillsDelta formats a mid-session skills index change note matching Hermes skills_index_delta.py.
// Returns "" if the set of skill names is unchanged.
func ComputeSkillsDelta(frozenNames []string, currentEntries []SkillIndexEntry) string {
	frozenSet := make(map[string]bool, len(frozenNames))
	for _, n := range frozenNames {
		if t := strings.TrimSpace(n); t != "" {
			frozenSet[t] = true
		}
	}

	currentMap := make(map[string]SkillIndexEntry, len(currentEntries))
	for _, e := range currentEntries {
		n := strings.TrimSpace(e.Name)
		if n != "" {
			currentMap[n] = e
		}
	}

	var added []SkillIndexEntry
	for name, e := range currentMap {
		if !frozenSet[name] {
			added = append(added, e)
		}
	}
	var removed []string
	for name := range frozenSet {
		if _, ok := currentMap[name]; !ok {
			removed = append(removed, name)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return ""
	}

	sort.Slice(added, func(i, j int) bool { return added[i].Name < added[j].Name })
	sort.Strings(removed)

	parts := []string{skillsDeltaPrefix}
	if len(added) > 0 {
		parts = append(parts, skillsDeltaAddedHead)
		for _, e := range added {
			desc := truncateDesc(e.Description, SkillPromptDescLimit)
			if desc != "" {
				parts = append(parts, fmt.Sprintf("    - %s: %s", e.Name, desc))
			} else {
				parts = append(parts, fmt.Sprintf("    - %s", e.Name))
			}
		}
	}
	if len(removed) > 0 {
		parts = append(parts, fmt.Sprintf("%s %s", skillsDeltaRemovedHead, strings.Join(removed, ", ")))
	}
	return strings.Join(parts, "\n") + "]"
}

// ComputeSkillsDeltaWithState behaves like ComputeSkillsDelta, and additionally emits
// the "accurate again" superseding note when the catalog matches frozenNames after a prior delta.
func ComputeSkillsDeltaWithState(frozenNames []string, currentEntries []SkillIndexEntry, hadPriorDelta bool) string {
	delta := ComputeSkillsDelta(frozenNames, currentEntries)
	if delta == "" && hadPriorDelta {
		return skillsDeltaPrefix + skillsDeltaAccurateAgain + "]"
	}
	return delta
}
