package store

import (
	"errors"
	"strings"
)

// MySQL persists extra parentheses and character-set introducers in CHECKs.
// Compare the expression tree, preserving AND/OR grouping and literal case;
// deleting all parentheses could accidentally accept a weaker constraint.
func normalizeMySQLMemoryCheck(clause string) (string, error) {
	// CHECK_CLAUSE escapes literal delimiters on some MySQL releases.
	// Our fixed enum literals contain no quotes or backslashes.
	clause = strings.ReplaceAll(clause, "\\'", "'")
	var tokens []string
	for i := 0; i < len(clause); {
		c := clause[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'' || c == '`':
			start, quote := i, c
			i++
			closed := false
			for i < len(clause) {
				if clause[i] == quote {
					i++
					if i < len(clause) && clause[i] == quote {
						i++
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", errors.New("invalid memory CHECK quoting")
			}
			token := clause[start:i]
			if quote == '`' {
				token = strings.ToLower(token[1 : len(token)-1])
			}
			tokens = append(tokens, token)
		case c == '(' || c == ')' || c == ',' || c == '=':
			tokens = append(tokens, string(c))
			i++
		case c == '<' || c == '>':
			start := i
			i++
			if i < len(clause) && (clause[i] == '=' || c == '<' && clause[i] == '>') {
				i++
			}
			tokens = append(tokens, clause[start:i])
		default:
			start := i
			for i < len(clause) && (clause[i] >= 'a' && clause[i] <= 'z' ||
				clause[i] >= 'A' && clause[i] <= 'Z' || clause[i] >= '0' && clause[i] <= '9' || clause[i] == '_') {
				i++
			}
			if start == i {
				return "", errors.New("unsupported memory CHECK syntax")
			}
			token := strings.ToLower(clause[start:i])
			switch token {
			case "_ascii", "_utf8mb4", "_utf8mb3", "_binary":
				// Only an actual quoted literal may have a charset introducer.
				if i >= len(clause) || clause[i] != '\'' {
					return "", errors.New("invalid memory CHECK introducer")
				}
			default:
				tokens = append(tokens, token)
			}
		}
	}
	p := memoryCheckParser{tokens: tokens}
	expression, err := p.expression(0)
	if err != nil || p.pos != len(tokens) {
		return "", errors.New("invalid memory CHECK expression")
	}
	return expression, nil
}

type memoryCheckParser struct {
	tokens []string
	pos    int
}

func (p *memoryCheckParser) take(token string) bool {
	if p.pos < len(p.tokens) && p.tokens[p.pos] == token {
		p.pos++
		return true
	}
	return false
}

func (p *memoryCheckParser) atom() (string, error) {
	if p.take("(") {
		result, err := p.expression(0)
		if err != nil || !p.take(")") {
			return "", errors.New("invalid memory CHECK group")
		}
		return result, nil
	}
	if p.pos >= len(p.tokens) {
		return "", errors.New("missing memory CHECK operand")
	}
	token := p.tokens[p.pos]
	p.pos++
	if strings.ContainsAny(token, "(),=<>") && !strings.HasPrefix(token, "'") {
		return "", errors.New("invalid memory CHECK operand")
	}
	if p.take("(") {
		args, err := p.list()
		if err != nil {
			return "", err
		}
		if token == "octet_length" {
			token = "length"
		}
		return token + "(" + strings.Join(args, ",") + ")", nil
	}
	return token, nil
}

// list is entered after consuming '(' and includes the closing delimiter.
func (p *memoryCheckParser) list() ([]string, error) {
	var items []string
	for {
		item, err := p.expression(0)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if p.take(")") {
			return items, nil
		}
		if !p.take(",") {
			return nil, errors.New("invalid memory CHECK list")
		}
	}
}

func (p *memoryCheckParser) expression(minimum int) (string, error) {
	left, err := p.atom()
	if err != nil {
		return "", err
	}
	for p.pos < len(p.tokens) {
		op := p.tokens[p.pos]
		precedence := -1
		switch op {
		case "or":
			precedence = 0
		case "and":
			precedence = 1
		case "=", "<>", ">", "<", ">=", "<=", "in", "is":
			precedence = 2
		}
		if precedence < minimum {
			break
		}
		p.pos++
		var right string
		switch op {
		case "is":
			if p.take("not") {
				op = "is-not"
			}
			if !p.take("null") {
				return "", errors.New("invalid memory CHECK null comparison")
			}
			right = "null"
		case "in":
			if !p.take("(") {
				return "", errors.New("invalid memory CHECK membership")
			}
			items, err := p.list()
			if err != nil {
				return "", err
			}
			right = "[" + strings.Join(items, ",") + "]"
		default:
			right, err = p.expression(precedence + 1)
			if err != nil {
				return "", err
			}
		}
		left = op + "[" + left + "," + right + "]"
	}
	return left, nil
}
