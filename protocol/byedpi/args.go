package byedpi

import (
	"fmt"
	"strings"
)

type flagSpec struct {
	short string
	value bool
}

// Strategy flags mirrored from the pinned CIADPI v0.17.3 getopt table.
// Process, listener and OS-specific protect flags are intentionally excluded.
var strategyFlags = map[string]flagSpec{
	"auto": {"A", true}, "auto-mode": {"L", true}, "cache-ttl": {"u", true}, "cache-dump": {"y", true},
	"copy": {"B", true}, "proto": {"K", true}, "hosts": {"H", true}, "pf": {"V", true}, "round": {"R", true},
	"split": {"s", true}, "disorder": {"d", true}, "oob": {"o", true}, "disoob": {"q", true},
	"fake": {"f", true}, "fake-sni": {"n", true}, "ttl": {"t", true}, "fake-data": {"l", true},
	"fake-offset": {"O", true}, "fake-tls-mod": {"Q", true}, "oob-data": {"e", true},
	"mod-http": {"M", true}, "tlsrec": {"r", true}, "tlsminor": {"m", true}, "udp-fake": {"a", true},
	"def-ttl": {"g", true}, "wait-send": {"Z", false}, "await-int": {"W", true}, "ipset": {"j", true},
	"drop-sack": {"Y", false}, "tfo": {"F", false},
}

var shortFlags = func() map[byte]bool {
	out := make(map[byte]bool)
	for _, spec := range strategyFlags {
		out[spec.short[0]] = spec.value
	}
	return out
}()

// ParseArgs tokenizes CLI-style arguments without shell expansion and validates
// options before the outbound is started. It preserves original ordering,
// especially repeated --auto groups.
func ParseArgs(input string) ([]string, error) {
	tokens, err := splitArgs(input)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if token == "--" {
			return nil, fmt.Errorf("unexpected positional arguments are not supported")
		}
		if strings.HasPrefix(token, "--") {
			name, inline, hasInline := strings.Cut(strings.TrimPrefix(token, "--"), "=")
			spec, ok := strategyFlags[name]
			if !ok {
				if name == "ip" || name == "port" || name == "daemon" || name == "pidfile" || name == "http-connect" || name == "transparent" {
					return nil, fmt.Errorf("--%s controls the standalone listener and is not valid for a ByeDPI outbound", name)
				}
				return nil, fmt.Errorf("unsupported ByeDPI option --%s", name)
			}
			if spec.value {
				if hasInline {
					if inline == "" {
						return nil, fmt.Errorf("--%s requires a value", name)
					}
				} else {
					if i+1 >= len(tokens) || looksLikeFlag(tokens[i+1]) {
						return nil, fmt.Errorf("--%s requires a value", name)
					}
					i++
				}
			} else if hasInline {
				return nil, fmt.Errorf("--%s does not take a value", name)
			}
			continue
		}
		if !strings.HasPrefix(token, "-") || token == "-" {
			return nil, fmt.Errorf("unexpected positional argument %q", token)
		}
		for j := 1; j < len(token); j++ {
			short := token[j]
			needsValue, ok := shortFlags[short]
			if !ok {
				if short == 'i' || short == 'p' || short == 'D' || short == 'w' || short == 'G' || short == 'E' {
					return nil, fmt.Errorf("-%c controls the standalone listener and is not valid for a ByeDPI outbound", short)
				}
				return nil, fmt.Errorf("unsupported ByeDPI option -%c", short)
			}
			if needsValue {
				if j+1 < len(token) {
					break
				}
				if i+1 >= len(tokens) || looksLikeFlag(tokens[i+1]) {
					return nil, fmt.Errorf("-%c requires a value", short)
				}
				i++
				break
			}
		}
	}
	return tokens, nil
}

func looksLikeFlag(tok string) bool {
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return false
	}
	if len(tok) >= 2 && tok[1] >= '0' && tok[1] <= '9' {
		return false
	}
	return true
}

func splitArgs(input string) ([]string, error) {
	var out []string
	var token strings.Builder
	var quote rune
	escaped, active := false, false
	for _, r := range input {
		if escaped {
			token.WriteRune(r)
			escaped = false
			active = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			active = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				token.WriteRune(r)
			}
			active = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			active = true
			continue
		}
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if active {
				out = append(out, token.String())
				token.Reset()
				active = false
			}
			continue
		}
		token.WriteRune(r)
		active = true
	}
	if escaped {
		return nil, fmt.Errorf("trailing escape in ByeDPI args")
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in ByeDPI args")
	}
	if active {
		out = append(out, token.String())
	}
	return out, nil
}
