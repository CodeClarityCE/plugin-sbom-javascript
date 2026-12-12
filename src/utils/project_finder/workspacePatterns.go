package project_finder

import (
	"path"
	"slices"
	"strings"
)

// The longest workspace pattern that is read.
const maxPatternLength = 1024

// segment is one part of a pattern, between two slashes.
type segment struct {
	text    string
	literal bool
}

// pattern is a workspace pattern, relative to the project folder.
type pattern []segment

// anyDepth matches any number of folders.
var anyDepth = segment{text: "**"}

// state is a position in a pattern: the segments before next already matched.
type state struct {
	pattern *pattern
	next    int
}

// literalPattern returns the pattern that matches only the given folder.
func literalPattern(folder string) pattern {
	var result pattern
	for name := range strings.SplitSeq(folder, "/") {
		result = append(result, segment{text: name, literal: true})
	}
	return result
}

// isLiteral reports whether the pattern has no wildcard.
func (p pattern) isLiteral() bool {
	return !slices.ContainsFunc(p, func(s segment) bool { return !s.literal })
}

// parseSegment reads one part of a pattern. It returns false if the syntax is not supported.
// Package managers disagree on what extended globs such as "!(a)" match, so they are not supported.
func parseSegment(text string) (segment, bool) {
	if text == anyDepth.text {
		return anyDepth, true
	}
	for _, unsupported := range []string{"!(", "@(", "+(", "*(", "?(", "\\", "{", "}"} {
		if strings.Contains(text, unsupported) {
			return segment{}, false
		}
	}
	// Go writes a negated class [^a], package managers also accept [!a].
	text = strings.ReplaceAll(text, "[!", "[^")
	if _, err := path.Match(text, ""); err != nil {
		return segment{}, false
	}
	return segment{text: text, literal: !strings.ContainsAny(text, "*?[")}, true
}

// matches reports whether the segment matches a folder name.
// A wildcard matches a name starting with a dot only if hidden is true.
func (s segment) matches(name string, hidden bool) bool {
	if s.literal {
		return s.text == name
	}
	if !hidden && strings.HasPrefix(name, ".") && !strings.HasPrefix(s.text, ".") {
		return false
	}
	matched, _ := path.Match(s.text, name)
	return matched
}

// start returns the states of the patterns before any folder name is read.
func start(patterns []pattern) []state {
	var states []state
	for i := range patterns {
		states = addState(states, state{pattern: &patterns[i]})
	}
	return states
}

// addState adds a state, and the one after it when it is at a "**", which can match nothing.
// Each pattern's states are added in order, so a duplicate is always among the last two.
func addState(states []state, added state) []state {
	if !slices.Contains(states[max(0, len(states)-2):], added) {
		states = append(states, added)
	}
	if added.next < len(*added.pattern) && (*added.pattern)[added.next].text == anyDepth.text {
		return addState(states, state{pattern: added.pattern, next: added.next + 1})
	}
	return states
}

// advance returns the states after reading one folder name.
func advance(states []state, name string, hidden bool, limit *budget) []state {
	var result []state
	for _, current := range states {
		if current.next == len(*current.pattern) {
			continue
		}
		expected := (*current.pattern)[current.next]
		if !limit.spend(1 + len(expected.text)) {
			return nil
		}
		if expected.text == anyDepth.text {
			if hidden || !strings.HasPrefix(name, ".") {
				result = addState(result, current)
			}
		} else if expected.matches(name, hidden) {
			result = addState(result, state{pattern: current.pattern, next: current.next + 1})
		}
	}
	return result
}

// advanceAll reads the folder names of a path one by one.
func advanceAll(states []state, folder string, hidden bool, limit *budget) []state {
	for name := range strings.SplitSeq(folder, "/") {
		if len(states) == 0 || name == "." {
			break
		}
		states = advance(states, name, hidden, limit)
	}
	return states
}

// accepts reports whether one of the patterns matched completely.
func accepts(states []state) bool {
	return slices.ContainsFunc(states, func(s state) bool { return s.next == len(*s.pattern) })
}

// acceptsAllBelow reports whether one of the patterns matches every folder below.
func acceptsAllBelow(states []state) bool {
	return slices.ContainsFunc(states, func(s state) bool {
		return s.next == len(*s.pattern)-1 && (*s.pattern)[s.next].text == anyDepth.text
	})
}

// expandBraces turns "{a,b}/c" into "a/c" and "b/c".
// It returns false if a brace has no comma or is not closed.
func expandBraces(text string, limit *budget) ([]string, bool) {
	before, rest, found := strings.Cut(text, "{")
	if !limit.spend(1 + len(text)) {
		return nil, false
	}
	if !found {
		return []string{text}, true
	}
	var choices []string
	depth, from := 0, 0
	for i, char := range rest {
		switch {
		case char == '{':
			depth++
		case char == '}' && depth > 0:
			depth--
		case char == ',' && depth == 0:
			choices = append(choices, rest[from:i])
			from = i + 1
		case char == '}':
			if len(choices) == 0 {
				return nil, false
			}
			var result []string
			for _, choice := range append(choices, rest[from:i]) {
				expanded, ok := expandBraces(before+choice+rest[i+1:], limit)
				if !ok {
					return nil, false
				}
				result = append(result, expanded...)
			}
			return result, true
		}
	}
	return nil, false
}
