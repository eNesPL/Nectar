package vfs

import "strings"

type listOp uint8

const (
	opSeq listOp = iota // ;
	opAnd               // &&
	opOr                // ||
)

type parsedCmd struct {
	args        []string
	redirOut    string
	redirAppend bool
}

type listEntry struct {
	pipeline []parsedCmd
	nextOp   listOp
}

type parsedList struct {
	entries   []listEntry
	truncated bool
}

type tokenKind uint8

const (
	tokWord tokenKind = iota
	tokSemi
	tokAnd
	tokOr
	tokPipe
	tokRedirOut
	tokRedirApp
	tokRedirIn
)

type lexToken struct {
	kind tokenKind
	val  string
}

// parseLine tokenizes and parses a shell line without panicking on arbitrary input.
// Supports '...', "...", backslash escapes, $VAR / ${VAR}, &&, ||, ;, |, >, >>.
func parseLine(input string, expand func(string) string) parsedList {
	tokens := lexLine(input, expand)
	if len(tokens) == 0 {
		return parsedList{}
	}

	var list parsedList
	var curEntry listEntry
	var curCmd parsedCmd
	totalCmds := 0

	flushCmd := func() {
		if len(curCmd.args) > 0 || curCmd.redirOut != "" {
			if totalCmds < maxSegments {
				curEntry.pipeline = append(curEntry.pipeline, curCmd)
				totalCmds++
			} else {
				list.truncated = true
			}
		}
		curCmd = parsedCmd{}
	}

	flushEntry := func(op listOp) {
		flushCmd()
		if len(curEntry.pipeline) > 0 {
			curEntry.nextOp = op
			list.entries = append(list.entries, curEntry)
		}
		curEntry = listEntry{}
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok.kind {
		case tokWord:
			// Ignore standalone fd redirections like 2>&1
			if tok.val == "2>&1" || tok.val == "1>&2" {
				continue
			}
			// Handle inline 2>/dev/null or 2>>file by discarding stderr redir.
			if strings.HasPrefix(tok.val, "2>") {
				if tok.val == "2>" || tok.val == "2>>" {
					if i+1 < len(tokens) && tokens[i+1].kind == tokWord {
						i++
					}
				}
				continue
			}
			if len(curCmd.args) < 128 {
				curCmd.args = append(curCmd.args, tok.val)
			}
		case tokRedirOut, tokRedirApp:
			if i+1 < len(tokens) && tokens[i+1].kind == tokWord {
				curCmd.redirOut = tokens[i+1].val
				curCmd.redirAppend = (tok.kind == tokRedirApp)
				i++
			}
		case tokRedirIn:
			// Tolerate input redirection syntax safely.
			if i+1 < len(tokens) && tokens[i+1].kind == tokWord {
				i++
			}
		case tokPipe:
			flushCmd()
		case tokSemi:
			flushEntry(opSeq)
		case tokAnd:
			flushEntry(opAnd)
		case tokOr:
			flushEntry(opOr)
		}
	}
	flushEntry(opSeq)
	return list
}

func lexLine(s string, expand func(string) string) []lexToken {
	var tokens []lexToken
	n := len(s)
	i := 0
	maxTokens := maxSegments * 8

	for i < n && len(tokens) < maxTokens {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// Comments starting at word boundary.
		if c == '#' {
			break
		}
		switch c {
		case ';':
			tokens = append(tokens, lexToken{kind: tokSemi})
			i++
			continue
		case '|':
			if i+1 < n && s[i+1] == '|' {
				tokens = append(tokens, lexToken{kind: tokOr})
				i += 2
			} else {
				tokens = append(tokens, lexToken{kind: tokPipe})
				i++
			}
			continue
		case '&':
			if i+1 < n && s[i+1] == '&' {
				tokens = append(tokens, lexToken{kind: tokAnd})
				i += 2
			} else {
				// Ignore background '&' and treat as sequence separator.
				tokens = append(tokens, lexToken{kind: tokSemi})
				i++
			}
			continue
		case '>':
			if i+1 < n && s[i+1] == '>' {
				tokens = append(tokens, lexToken{kind: tokRedirApp})
				i += 2
			} else {
				tokens = append(tokens, lexToken{kind: tokRedirOut})
				i++
			}
			continue
		case '<':
			tokens = append(tokens, lexToken{kind: tokRedirIn})
			i++
			continue
		}

		// Handle 2> / 2>> attached directly without spaces.
		if (c == '2' || c == '1') && i+1 < n && s[i+1] == '>' {
			// Check for 2>&1 / 1>&2
			if i+3 < n && s[i+2] == '&' && (s[i+3] == '1' || s[i+3] == '2') {
				tokens = append(tokens, lexToken{kind: tokWord, val: s[i : i+4]})
				i += 4
				continue
			}
			// Check for 2>> or 2>
			if i+2 < n && s[i+2] == '>' {
				tokens = append(tokens, lexToken{kind: tokWord, val: s[i : i+3]})
				i += 3
				continue
			}
			tokens = append(tokens, lexToken{kind: tokWord, val: s[i : i+2]})
			i += 2
			continue
		}

		// Read a single word (may mix quoted and unquoted segments).
		var b strings.Builder
		for i < n {
			ch := s[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '|' || ch == '&' || ch == '>' || ch == '<' {
				break
			}
			if ch == '\'' {
				i++
				for i < n && s[i] != '\'' {
					b.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == '\'' {
					i++
				}
				continue
			}
			if ch == '"' {
				i++
				for i < n && s[i] != '"' {
					if s[i] == '\\' && i+1 < n {
						next := s[i+1]
						if next == '"' || next == '\\' || next == '$' || next == '`' {
							b.WriteByte(next)
							i += 2
							continue
						}
					}
					if s[i] == '$' && expand != nil {
						val, consumed := readVar(s[i:], expand)
						b.WriteString(val)
						i += consumed
						continue
					}
					b.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == '"' {
					i++
				}
				continue
			}
			if ch == '\\' && i+1 < n {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if ch == '$' && expand != nil {
				val, consumed := readVar(s[i:], expand)
				b.WriteString(val)
				i += consumed
				continue
			}
			b.WriteByte(ch)
			i++
		}
		tokens = append(tokens, lexToken{kind: tokWord, val: b.String()})
	}

	return tokens
}

func readVar(s string, expand func(string) string) (string, int) {
	if len(s) < 2 || s[0] != '$' {
		return "$", 1
	}
	if s[1] == '{' {
		end := strings.IndexByte(s[2:], '}')
		if end >= 0 {
			name := s[2 : 2+end]
			if name == "" {
				return "", 3
			}
			return expand(name), end + 3
		}
		return "$", 1
	}
	if s[1] == '?' || s[1] == '$' {
		return expand(s[1:2]), 2
	}
	if !isVarStart(s[1]) {
		return "$", 1
	}
	j := 2
	for j < len(s) && isVarChar(s[j]) {
		j++
	}
	return expand(s[1:j]), j
}

func isVarStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isVarChar(c byte) bool {
	return isVarStart(c) || (c >= '0' && c <= '9')
}
