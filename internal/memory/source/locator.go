package source

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"kbgo/internal/memory"
)

func cloneLocator(l memory.Locator) memory.Locator {
	if l.Start != nil {
		start := *l.Start
		l.Start = &start
	}
	if l.End != nil {
		end := *l.End
		l.End = &end
	}
	return l
}

func locate(content []byte, locator memory.Locator) ([]byte, error) {
	start, end, err := locateRange(content, locator)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(content[start:end]), nil
}

func locateRange(content []byte, locator memory.Locator) (int64, int64, error) {
	if locator.Validate() != nil || !utf8.Valid(content) {
		return 0, 0, ErrLocator
	}
	var start, end int64
	switch locator.Kind {
	case "byte":
		start, end = *locator.Start, *locator.End
	case "line":
		lines := lineOffsets(content)
		if *locator.Start > int64(len(lines)-1) || *locator.End > int64(len(lines)-1) {
			return 0, 0, ErrLocator
		}
		start, end = int64(lines[*locator.Start-1]), int64(lines[*locator.End])
	case "section":
		var err error
		start, end, err = sectionRange(content, locator.Value)
		if err != nil {
			return 0, 0, err
		}
	default:
		return 0, 0, ErrUnsupported // No guessed symbol parsing in Markdown.
	}
	if start < 0 || end <= start || end > int64(len(content)) ||
		start > 0 && !utf8.RuneStart(content[start]) ||
		end < int64(len(content)) && !utf8.RuneStart(content[end]) {
		return 0, 0, ErrLocator
	}
	return start, end, nil
}

// A trailing newline terminates its preceding line; it does not add a phantom
// empty line. Selected lines retain their original LF/CRLF bytes.
func lineOffsets(content []byte) []int {
	offsets := []int{0}
	for i, c := range content {
		if c == '\n' && i+1 < len(content) {
			offsets = append(offsets, i+1)
		}
	}
	if len(content) > 0 {
		offsets = append(offsets, len(content))
	}
	return offsets
}

// Named sections use exact ATX heading text, include the heading, and end at
// the next heading of equal or lower depth. Duplicate titles are ambiguous.
// Frontmatter, fenced code and HTML comments cannot manufacture headings.
func sectionRange(content []byte, title string) (int64, int64, error) {
	type heading struct {
		offset, depth int
		title         string
	}
	headings := []heading{}
	offsets := lineOffsets(content)
	frontmatter, comment := false, false
	var fence byte
	fenceWidth := 0
	for i := 0; i+1 < len(offsets); i++ {
		line := strings.TrimSuffix(strings.TrimSuffix(string(content[offsets[i]:offsets[i+1]]), "\n"), "\r")
		if i == 0 && line == "---" {
			frontmatter = true
			continue
		}
		if frontmatter {
			if line == "---" {
				frontmatter = false
			}
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		if len(line)-len(trimmed) > 3 {
			continue
		}
		if fence != 0 {
			width := len(trimmed) - len(strings.TrimLeft(trimmed, string(fence)))
			if width >= fenceWidth && strings.TrimSpace(trimmed[width:]) == "" {
				fence, fenceWidth = 0, 0
			}
			continue
		}
		if !comment {
			for _, marker := range []byte{'`', '~'} {
				width := len(trimmed) - len(strings.TrimLeft(trimmed, string(marker)))
				if width >= 3 {
					fence, fenceWidth = marker, width
					break
				}
			}
			if fence != 0 {
				continue
			}
		}
		// Strip comments including comments continuing across multiple lines.
		var visible strings.Builder
		for rest := trimmed; rest != ""; {
			if comment {
				index := strings.Index(rest, "-->")
				if index < 0 {
					break
				}
				comment, rest = false, rest[index+3:]
			} else if index := strings.Index(rest, "<!--"); index >= 0 {
				visible.WriteString(rest[:index])
				comment, rest = true, rest[index+4:]
			} else {
				visible.WriteString(rest)
				break
			}
		}
		trimmed = visible.String()
		depth := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
		if depth < 1 || depth > 6 || depth == len(trimmed) ||
			trimmed[depth] != ' ' && trimmed[depth] != '\t' {
			continue
		}
		text := strings.TrimSpace(trimmed[depth:])
		closing := strings.TrimRight(text, "#")
		if closing != text && (closing == "" || strings.HasSuffix(closing, " ") || strings.HasSuffix(closing, "\t")) {
			text = strings.TrimSpace(closing)
		}
		headings = append(headings, heading{offsets[i], depth, text})
	}
	found := -1
	for i, h := range headings {
		if h.title == title {
			if found != -1 {
				return 0, 0, ErrLocator
			}
			found = i
		}
	}
	if found < 0 {
		return 0, 0, ErrLocator
	}
	start, end := headings[found].offset, len(content)
	for _, h := range headings[found+1:] {
		if h.depth <= headings[found].depth {
			end = h.offset
			break
		}
	}
	return int64(start), int64(end), nil
}
