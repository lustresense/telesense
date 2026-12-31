package telegram

import (
	"regexp"
	"strings"
)

var (
	reDisplayMath = regexp.MustCompile(`\\\[(.*?)\\\]`)
	reInlineMath  = regexp.MustCompile(`\\\((.*?)\\\)`)
	reFrac        = regexp.MustCompile(`\\frac\{([^{}]+)\}\{([^{}]+)\}`)
	reSqrt        = regexp.MustCompile(`\\sqrt\{([^{}]+)\}`)
)

var latexReplacements = []struct {
	from string
	to   string
}{
	{`\alpha`, "α"},
	{`\beta`, "β"},
	{`\gamma`, "γ"},
	{`\delta`, "δ"},
	{`\epsilon`, "ε"},
	{`\theta`, "θ"},
	{`\lambda`, "λ"},
	{`\mu`, "μ"},
	{`\pi`, "π"},
	{`\sigma`, "σ"},
	{`\omega`, "ω"},
	{`\Delta`, "Δ"},
	{`\Sigma`, "Σ"},
	{`\Omega`, "Ω"},
	{`\infty`, "∞"},
	{`\approx`, "≈"},
	{`\neq`, "≠"},
	{`\leq`, "≤"},
	{`\geq`, "≥"},
	{`\times`, "×"},
	{`\div`, "÷"},
	{`\pm`, "±"},
	{`\cdot`, "·"},
	{`\to`, "→"},
	{`\rightarrow`, "→"},
	{`\leftarrow`, "←"},
	{`\Rightarrow`, "⇒"},
	{`\sum`, "∑"},
	{`\prod`, "∏"},
	{`\int`, "∫"},
	{`\partial`, "∂"},
}

// NormalizeLaTeX converts common LaTeX math delimiters and symbols into readable Unicode
// so Telegram renders equations cleanly without raw backslashes.
func NormalizeLaTeX(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	res := reDisplayMath.ReplaceAllString(s, "$1")
	res = reInlineMath.ReplaceAllString(res, "$1")
	res = reFrac.ReplaceAllString(res, "($1)/($2)")
	res = reSqrt.ReplaceAllString(res, "√($1)")
	for _, rep := range latexReplacements {
		res = strings.ReplaceAll(res, rep.from, rep.to)
	}
	return res
}
